// Copyright 2020 YBCZ, Inc. All rights reserved.
//
// Use of this source code is governed by a MIT license
// that can be found in the LICENSE file in the root of the source
// tree.

package wx

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"time"
)

// MchCredential V3 接口证书管理器
// 统一管理公钥模式和平台证书模式的签名序列号提供与验签
type MchCredential struct {
	// 公钥模式
	publicKey   *rsa.PublicKey
	publicKeyId string

	// 平台证书模式
	certs      map[string]*x509.Certificate
	lastUpdate time.Time

	// 初始化时使用，用于触发平台证书首次下载
	initCtx context.Context
}

// SignSerial 返回请求头 Wechatpay-Serial 应使用的值
func (c *MchCredential) SignSerial() string {
	if c.publicKey != nil && c.publicKeyId != "" {
		return c.publicKeyId
	}
	// 平台证书模式：返回最晚过期的证书序列号
	best := c.bestCert()
	if best != nil {
		return fmt.Sprintf("%X", best.SerialNumber)
	}
	return ""
}

// Verify 验签
// 公钥模式下使用微信支付公钥；平台证书模式下查找对应证书
func (c *MchCredential) Verify(header http.Header, body []byte) error {
	signRaw, err := base64.StdEncoding.DecodeString(header.Get("Wechatpay-Signature"))
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(fmt.Sprintf("%v\n%s\n%s\n",
		header.Get("Wechatpay-Timestamp"),
		header.Get("Wechatpay-Nonce"), string(body))))

	// 公钥模式：响应 Wechatpay-Serial 匹配 publicKeyId
	if c.publicKey != nil && header.Get("Wechatpay-Serial") == c.publicKeyId {
		return rsa.VerifyPKCS1v15(c.publicKey, crypto.SHA256, hash[:], signRaw)
	}

	// 平台证书模式：从缓存中查找对应证书
	cert := c.certs[header.Get("Wechatpay-Serial")]
	if cert == nil {
		log.Println("wx: credential 未能在缓存中匹配到证书", header.Get("Wechatpay-Serial"))
		return nil
	}
	return rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, hash[:], signRaw)
}

// PublicKey 返回用于 RSA 加密的公钥
// 公钥模式返回微信支付公钥；平台证书模式返回最晚过期的平台证书公钥
func (c *MchCredential) PublicKey() *rsa.PublicKey {
	if c.publicKey != nil {
		return c.publicKey
	}
	best := c.bestCert()
	if best != nil {
		return best.PublicKey.(*rsa.PublicKey)
	}
	return nil
}

// PlatformCertificates 返回所有平台证书（用于持久化）
func (c *MchCredential) PlatformCertificates() []*x509.Certificate {
	var out []*x509.Certificate
	for _, cert := range c.certs {
		out = append(out, cert)
	}
	return out
}

// mergeCerts 合并证书到缓存（由 MchAccount.DownloadV3Cert 调用）
func (c *MchCredential) mergeCerts(certs []*x509.Certificate) {
	for _, cert := range certs {
		c.certs[fmt.Sprintf("%X", cert.SerialNumber)] = cert
		c.lastUpdate = time.Now()
	}
}

// bestCert 返回最晚过期的有效平台证书
func (c *MchCredential) bestCert() *x509.Certificate {
	var best *x509.Certificate
	for s := range c.certs {
		if c.certs[s].NotAfter.Before(time.Now().AddDate(0, 0, -1)) {
			delete(c.certs, s)
		} else if best == nil {
			best = c.certs[s]
		} else if c.certs[s].NotAfter.After(best.NotAfter) {
			best = c.certs[s]
		}
	}
	return best
}

// MchWithPublicKey 公钥模式：设置微信支付公钥及公钥ID
func MchWithPublicKey(pubKey []byte, pubKeyId string) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		pk, err := x509.ParsePKCS1PublicKey(pubKey)
		if err != nil {
			return fmt.Errorf("wx: 微信支付公钥解析失败: %w", err)
		}
		if ma.credential == nil {
			ma.credential = &MchCredential{certs: make(map[string]*x509.Certificate)}
		}
		ma.credential.publicKey = pk
		ma.credential.publicKeyId = pubKeyId
		return nil
	})
}

// MchWithPlatformCertificates 平台证书模式：预热证书并在初始化阶段首次下载
// 需要先通过 WithV3Secret 设置 API V3 密钥
func MchWithPlatformCertificates(ctx context.Context, certs [][]byte) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		if ma.credential == nil {
			ma.credential = &MchCredential{certs: make(map[string]*x509.Certificate)}
		}
		// 预热已有证书
		for i := range certs {
			c, err := x509.ParseCertificate(certs[i])
			if err != nil {
				return fmt.Errorf("wx: 平台证书解析失败: %w", err)
			}
			ma.credential.certs[fmt.Sprintf("%X", c.SerialNumber)] = c
		}
		ma.credential.initCtx = ctx
		return nil
	})
}
