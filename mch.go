// Copyright 2020 YBCZ, Inc. All rights reserved.
//
// Use of this source code is governed by a MIT license
// that can be found in the LICENSE file in the root of the source
// tree.

package wx

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	rand2 "crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/blusewang/wx/mch_api"
	"github.com/blusewang/wx/mch_api_v3"
)

// MchOption 商户配置选项
type MchOption interface {
	apply(ma *MchAccount) error
}

type mchOptionFunc func(*MchAccount) error

func (f mchOptionFunc) apply(ma *MchAccount) error { return f(ma) }

// MchWithCertPEM 使用 PEM 格式的证书和私钥
func MchWithCertPEM(certPEM, keyPEM []byte) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		certDER, _ := pem.Decode(certPEM)
		if certDER == nil {
			return fmt.Errorf("wx: 证书PEM解析失败")
		}
		cert, err := x509.ParseCertificate(certDER.Bytes)
		if err != nil {
			return fmt.Errorf("wx: 证书解析失败: %w", err)
		}
		ma.certX509 = cert

		keyDER, _ := pem.Decode(keyPEM)
		if keyDER == nil {
			return fmt.Errorf("wx: 私钥PEM解析失败")
		}
		o, err := x509.ParsePKCS8PrivateKey(keyDER.Bytes)
		if err != nil {
			return fmt.Errorf("wx: 私钥解析失败: %w", err)
		}
		ma.privateKey = o.(*rsa.PrivateKey)
		return nil
	})
}

// MchWithCertRaw 使用 DER 二进制的证书和私钥
func MchWithCertRaw(certDER, keyDER []byte) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return fmt.Errorf("wx: 证书解析失败: %w", err)
		}
		ma.certX509 = cert

		o, err := x509.ParsePKCS8PrivateKey(keyDER)
		if err != nil {
			return fmt.Errorf("wx: 私钥解析失败: %w", err)
		}
		ma.privateKey = o.(*rsa.PrivateKey)
		return nil
	})
}

// MchWithCertFilePath 使用 PEM 文件路径的证书和私钥
func MchWithCertFilePath(certPath, keyPath string) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return fmt.Errorf("wx: 读取证书文件失败 %s: %w", certPath, err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return fmt.Errorf("wx: 读取私钥文件失败 %s: %w", keyPath, err)
		}
		return MchWithCertPEM(certPEM, keyPEM).apply(ma)
	})
}

// MchWithV2Secret 设置 API V2 密钥
func MchWithV2Secret(secret string) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		ma.keyV2 = secret
		return nil
	})
}

// MchWithV3Secret 设置 API V3 密钥
func MchWithV3Secret(secret string) MchOption {
	return mchOptionFunc(func(ma *MchAccount) error {
		ma.keyV3 = secret
		return nil
	})
}

// MchAccount 商户账号
type MchAccount struct {
	MchId      string
	keyV2      string
	keyV3      string
	certX509   *x509.Certificate // 我的证书 x509版 用于辅助加解密
	privateKey *rsa.PrivateKey   // 我的Key
	credential *MchCredential    // V3 证书管理器（公钥模式或平台证书模式）
	Err        error             // 构造期间的错误
}

// NewMchAccount 实例化商户账号（链式调用，错误通过 ma.Err 获取）
//
// 必填：mchId + certificateOption（证书+私钥）
// 证书管理（二选一，都传则公钥优先）：
//   - WithPublicKey(pubKey, pubKeyId)         —— 公钥模式
//   - WithPlatformCertificates(ctx, certs)    —— 平台证书模式
//
// 可选：WithV2Secret、WithV3Secret（至少传一个）
func NewMchAccount(mchId string, certificateOption MchOption, args ...MchOption) (ma *MchAccount) {
	ma = &MchAccount{MchId: mchId}

	// 1. 证书必填
	if ma.Err = certificateOption.apply(ma); ma.Err != nil {
		return
	}

	// 2. 注入可选参数
	for _, opt := range args {
		if ma.Err = opt.apply(ma); ma.Err != nil {
			return
		}
	}

	if ma.Err = ma.Check(); ma.Err != nil {
		return
	}

	// 5. 平台证书模式 → 触发首次下载
	//    公钥和平台证书都传了 → 公钥优先，忽略平台证书
	if ma.credential.publicKey == nil {
		if ma.keyV3 == "" {
			ma.Err = fmt.Errorf("wx: 平台证书模式需要配置 V3 密钥")
			return
		}
		if ma.credential.initCtx != nil {
			ma.Err = ma.downloadV3Cert(ma.credential.initCtx)
			ma.credential.initCtx = nil // 释放
		}
	}

	return
}

func (ma MchAccount) Check() error {

	if ma.certX509 == nil && ma.privateKey == nil {
		return fmt.Errorf("wx: 至少需要商户证书")
	}

	// 3. 最低可用性检查：V2/V3 密钥至少有一个
	if ma.keyV2 == "" && ma.keyV3 == "" {
		return fmt.Errorf("wx: 至少需要配置 V2 密钥或 V3 密钥")
	}

	// 4. V3 证书管理器：公钥和平台证书必须有一个
	if ma.credential == nil {
		return fmt.Errorf("wx: 必须配置 WithPublicKey 或 WithPlatformCertificates")
	}
	return nil
}

func (ma MchAccount) Key3() string {
	return ma.keyV3
}

// NewMchReqWithApp 创建请求
func (ma MchAccount) NewMchReqWithApp(api mch_api.MchApi, appId string) IMchRequester {
	return new(mchReq{account: ma, api: api, appId: appId})
}

// NewMchReq 创建请求
func (ma MchAccount) NewMchReq(api mch_api.MchApi) IMchRequester {
	return &mchReq{account: ma, api: api}
}

// OrderSign4App 订单签名给App
func (ma MchAccount) OrderSign4App(or mch_api.PayUnifiedOrderRes) H {
	data := make(H)
	data["appid"] = or.AppId
	data["partnerid"] = or.MchId
	data["prepayid"] = or.PrepayId
	data["package"] = "Sign=WXPay"
	data["noncestr"] = NewRandStr(32)
	data["timestamp"] = time.Now().Unix()
	data["sign"] = ma.orderSign(data)
	delete(data, "appid")
	return data
}

// OrderSign 订单签名，适用于H5、小程序
func (ma MchAccount) OrderSign(or mch_api.PayUnifiedOrderRes) H {
	data := make(H)
	data["appId"] = or.AppId
	data["timeStamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	data["nonceStr"] = NewRandStr(32)
	data["package"] = fmt.Sprintf("prepay_id=%v", or.PrepayId)
	data["signType"] = "MD5"
	data["paySign"] = ma.orderSign(data)
	delete(data, "appId")
	data["timestamp"] = data["timeStamp"]
	delete(data, "timeStamp")
	return data
}

// PayNotify 验证支付成功通知
func (ma MchAccount) PayNotify(pn mch_api.PayNotify) bool {
	if !pn.IsSuccess() || pn.Sign == "" {
		return false
	}
	sign := pn.Sign
	if pn.SignType == mch_api.MchSignTypeMD5 || pn.SignType == "" {
		if sign == ma.signMd5(pn) {
			return true
		}
	} else if pn.SignType == mch_api.MchSignTypeHMACSHA256 {
		if sign == ma.signHmacSha256(pn) {
			return true
		}
	}
	return false
}

// DecryptRefundNotify 验证支付成功通知
func (ma MchAccount) DecryptRefundNotify(rn mch_api.RefundNotify) (body mch_api.RefundNotifyBody, err error) {
	raw, err := base64.StdEncoding.DecodeString(rn.ReqInfo)
	if err != nil {
		return
	}
	block, err := aes.NewCipher([]byte(fmt.Sprintf("%x", md5.Sum([]byte(ma.keyV2)))))
	if err != nil {
		return
	}
	length := len(raw)
	size := block.BlockSize()
	decrypted := make([]byte, len(raw))
	for bs, be := 0, size; bs < len(raw); bs, be = bs+size, be+size {
		block.Decrypt(decrypted[bs:be], raw[bs:be])
	}
	up := int(decrypted[length-1])
	decrypted = decrypted[:length-up]
	err = xml.Unmarshal(decrypted, &body)
	return
}

// RsaEncrypt 机要信息加密V2
func (ma MchAccount) RsaEncrypt(plain string) (out string) {
	pk := ma.credential.PublicKey()
	if pk == nil {
		return
	}
	raw, err := rsa.EncryptOAEP(sha1.New(), rand2.Reader, pk, []byte(plain), nil)
	if err != nil {
		return
	}
	out = base64.StdEncoding.EncodeToString(raw)
	return
}

// RsaEncryptV3 机要信息加密V3
func (ma MchAccount) RsaEncryptV3(plain string) (out string) {
	pk := ma.credential.PublicKey()
	if pk == nil {
		return
	}
	raw, err := rsa.EncryptOAEP(sha1.New(), rand2.Reader, pk, []byte(plain), nil)
	if err != nil {
		return
	}
	out = base64.StdEncoding.EncodeToString(raw)
	return
}

// RsaDecrypt 机要信息解密 兼容V2/V3
func (ma MchAccount) RsaDecrypt(ciphertext string) (out string, err error) {
	raw, _ := base64.StdEncoding.DecodeString(ciphertext)
	raw, err = rsa.DecryptOAEP(sha1.New(), rand2.Reader, ma.privateKey, raw, nil)
	if err != nil {
		return
	}
	out = string(raw)
	return
}

// DecryptAES256GCM AEAD_AES_256_GCM 解密
func (ma MchAccount) DecryptAES256GCM(nonce, associatedData, ciphertext string) (out []byte, err error) {
	decodedCiphertext, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return
	}
	block, err := aes.NewCipher([]byte(ma.keyV3))
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return
	}
	out, err = gcm.Open(nil, []byte(nonce), decodedCiphertext, []byte(associatedData))
	return
}

func (ma MchAccount) signMd5(obj interface{}) string {
	return fmt.Sprintf("%X", md5.Sum([]byte(mapSortByKey(obj2map(obj))+"&key="+ma.keyV2)))
}

func (ma MchAccount) signHmacSha256(obj interface{}) string {
	hm := hmac.New(sha256.New, []byte(ma.keyV2))
	hm.Write([]byte(mapSortByKey(obj2map(obj)) + "&key=" + ma.keyV2))
	return fmt.Sprintf("%X", hm.Sum(nil))
}

func (ma MchAccount) orderSign(data map[string]interface{}) string {
	return fmt.Sprintf("%X", md5.Sum([]byte(mapSortByKey(data)+"&key="+ma.keyV2)))
}

func (ma MchAccount) newPrivateClient(ctx context.Context) (cli *http.Client, err error) {
	cli = client(ctx)
	cli.Transport.(*mt).t.TLSClientConfig = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{ma.certX509.Raw}, PrivateKey: ma.privateKey}},
	}
	cli.Transport.(*mt).t.DisableCompression = true
	return
}

// NewMchReqV3 创建请求
func (ma MchAccount) NewMchReqV3(api mch_api_v3.MchApiV3) IMchV3Requester {
	return new(mchReqV3{account: ma, api: api})
}

// GetCertificate 获取平台证书（平台证书模式下返回最晚过期的证书）
func (ma MchAccount) GetCertificate(ctx context.Context) (cert *x509.Certificate, err error) {
	cred := ma.credential
	if cred == nil {
		return nil, nil
	}
	// 平台证书为空或过期 → 触发下载
	if len(cred.certs) == 0 || (cred.lastUpdate.Unix() > 0 && cred.lastUpdate.Add(1*time.Hour).Before(time.Now())) {
		if err = ma.downloadV3Cert(ctx); err != nil {
			return nil, err
		}
	}
	return cred.bestCert(), nil
}

// downloadV3Cert 获取微信支付官方证书（内部方法）
func (ma MchAccount) downloadV3Cert(ctx context.Context) (err error) {
	var res mch_api_v3.OtherCertificatesResp
	err = ma.NewMchReqV3(mch_api_v3.OtherCertificates).Bind(&res).Do(ctx, http.MethodGet)
	if err != nil {
		return
	}
	var certs []*x509.Certificate
	for _, item := range res.Data {
		ct, err := ma.DecryptAES256GCM(item.EncryptCertificate.Nonce, item.EncryptCertificate.AssociatedData, item.EncryptCertificate.Ciphertext)
		if err != nil {
			return err
		}
		cb, _ := pem.Decode(ct)
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return err
		}
		certs = append(certs, cert)
	}
	ma.credential.mergeCerts(certs)
	return
}

// SignBaseV3 V3版通用签名
func (ma MchAccount) SignBaseV3(message string) (sign string, err error) {
	s := sha256.New()
	s.Write([]byte(message))
	raw, err := rsa.SignPKCS1v15(rand2.Reader, ma.privateKey, crypto.SHA256, s.Sum(nil))
	if err != nil {
		return
	}
	sign = base64.StdEncoding.EncodeToString(raw)
	return
}

// VerifyV3 验签（委托给 MchCredential）
func (ma MchAccount) VerifyV3(ctx context.Context, header http.Header, body []byte) (err error) {
	if ma.credential == nil {
		return nil
	}
	// 平台证书模式且缓存为空 → 自动下载
	if ma.credential.publicKey == nil && len(ma.credential.certs) == 0 {
		if err = ma.downloadV3Cert(ctx); err != nil {
			return
		}
	}
	return ma.credential.Verify(header, body)
}

// SignJSAPIV3 JSAPI支付订单签名
func (ma MchAccount) SignJSAPIV3(appId, prepayId string) (out H, err error) {
	ts := time.Now().Unix()
	nonce := NewRandStr(32)
	s, err := ma.SignBaseV3(fmt.Sprintf("%v\n%v\n%v\nprepay_id=%v\n", appId, ts, nonce, prepayId))
	if err != nil {
		return
	}
	out = H{
		"timestamp": fmt.Sprintf("%v", ts),
		"nonceStr":  nonce,
		"package":   fmt.Sprintf("prepay_id=%v", prepayId),
		"signType":  "RSA",
		"paySign":   s,
	}
	return
}

// SignAppV3 App支付订单签名
func (ma MchAccount) SignAppV3(appId, prepayId string) (out H, err error) {
	ts := time.Now().Unix()
	nonce := NewRandStr(32)
	s, err := ma.SignBaseV3(fmt.Sprintf("%v\n%v\n%v\n%v\n", appId, ts, nonce, prepayId))
	if err != nil {
		return
	}
	out = H{
		"partnerid": ma.MchId,
		"prepayid":  prepayId,
		"package":   "Sign=WXPay",
		"noncestr":  nonce,
		"timestamp": ts,
		"sign":      s,
	}
	return
}

// PlatformCertificates 返回平台证书列表（用于持久化到数据库）
func (ma MchAccount) PlatformCertificates() []*x509.Certificate {
	if ma.credential == nil {
		return nil
	}
	return ma.credential.PlatformCertificates()
}
