// Copyright 2020 YBCZ, Inc. All rights reserved.
//
// Use of this source code is governed by a MIT license
// that can be found in the LICENSE file in the root of the source
// tree.

package wx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/blusewang/wx/mp_api"
	"github.com/google/go-querystring/query"
)

type MpRequester interface {
	Query(d interface{}) MpRequester
	SendData(d interface{}) MpRequester
	Bind(d interface{}) MpRequester
	NoAccessToken() MpRequester
	Download(ctx context.Context) (resp *http.Response, err error)
	Do(ctx context.Context) (err error)
	Upload(ctx context.Context) (err error)
}

// Api请求数据体
type mpReq struct {
	account  *MpAccount
	path     mp_api.MpApi
	param    interface{}
	sendData interface{}
	res      interface{}
	err      error
	noAT     bool
}

// Query 填充查询信息
// access_token 会自动填充，无需指定
func (mp *mpReq) Query(d interface{}) MpRequester {
	mp.param = d
	return mp
}

// SendData 填充POST里的Body数据
func (mp *mpReq) SendData(d interface{}) MpRequester {
	mp.sendData = d
	return mp
}

// Bind 绑定请求结果的解码数据体
func (mp *mpReq) Bind(d interface{}) MpRequester {
	if reflect.ValueOf(d).Kind() != reflect.Ptr {
		mp.err = errors.New("mp.Bind must be Ptr")
	}
	mp.res = d
	return mp
}

// NoAccessToken 无token
func (mp *mpReq) NoAccessToken() MpRequester {
	mp.noAT = true
	return mp
}

// Download 下载
func (mp *mpReq) Download(ctx context.Context) (resp *http.Response, err error) {
	if mp.err != nil {
		err = mp.err
		return
	}

	var v url.Values
	v, err = query.Values(mp.param)
	if err != nil {
		return
	}

	if !mp.noAT {
		if err = mp.account.TokenGuard(ctx); err != nil {
			return
		}
	}
	if !v.Has("access_token") && mp.account.AccessToken != "" {
		v.Set("access_token", mp.account.AccessToken)
	}
	if mp.account.ServerHost == "" {
		mp.account.ServerHost = mp_api.ServerHostUniversal
	}
	var apiUrl = fmt.Sprintf("https://%v/%v?%v", mp.account.ServerHost, mp.path, v.Encode())
	var req *http.Request
	if mp.sendData == nil {
		req, err = http.NewRequest(http.MethodGet, apiUrl, nil)
	} else {
		var buf = new(bytes.Buffer)
		var coder = json.NewEncoder(buf)
		coder.SetEscapeHTML(false)
		if err = coder.Encode(mp.sendData); err != nil {
			return
		}
		req, err = http.NewRequest(http.MethodPost, apiUrl, buf)
		req.Header.Set("Content-Type", "application/json")
	}
	if err != nil {
		return
	}
	return client(ctx).Do(req)
}

// Do 执行
func (mp *mpReq) Do(ctx context.Context) (err error) {
	if mp.err != nil {
		return mp.err
	}

	if !mp.noAT {
		if err = mp.account.TokenGuard(ctx); err != nil {
			return
		}
	}

	var v url.Values
	v, err = query.Values(mp.param)
	if err != nil {
		return err
	}

	if !v.Has("access_token") && mp.account.AccessToken != "" {
		v.Set("access_token", mp.account.AccessToken)
	}
	if mp.account.ServerHost == "" {
		mp.account.ServerHost = mp_api.ServerHostUniversal
	}
	var apiUrl = fmt.Sprintf("https://%v/%v?%v", mp.account.ServerHost, mp.path, v.Encode())
	var req *http.Request
	if mp.sendData == nil {
		req, err = http.NewRequest(http.MethodGet, apiUrl, nil)
	} else {
		var buf = new(bytes.Buffer)
		var coder = json.NewEncoder(buf)
		coder.SetEscapeHTML(false)
		if err = coder.Encode(mp.sendData); err != nil {
			return
		}
		req, err = http.NewRequest(http.MethodPost, apiUrl, buf)
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
	}
	if err != nil {
		return
	}
	resp, err := client(ctx).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if mp.res == nil {
		mp.res = &mp_api.MpBaseResp{}
	}
	if err = json.NewDecoder(resp.Body).Decode(mp.res); err != nil {
		return
	}
	rv := reflect.ValueOf(mp.res).Elem()
	for i := 0; i < rv.NumField(); i++ {
		iv := rv.Field(i)
		if iv.Type().String() == "mp_api.MpBaseResp" {
			if iv.FieldByName("ErrCode").Int() != 0 {
				err = errors.New(fmt.Sprintf("%v %v", iv.FieldByName("ErrCode").Int(), iv.FieldByName("ErrMsg").String()))
				return
			}
		}
	}
	bs, has := mp.res.(*mp_api.MpBaseResp)
	if has {
		if bs.ErrCode != 0 {
			err = errors.New(fmt.Sprintf("%v %v", bs.ErrCode, bs.ErrMsg))
		}
	}
	return
}

// Upload 上传文档。
func (mp *mpReq) Upload(ctx context.Context) (err error) {
	if mp.err != nil {
		return mp.err
	}

	if !mp.noAT {
		if err = mp.account.TokenGuard(ctx); err != nil {
			return
		}
	}

	if mp.sendData == nil {
		return errors.New("no form data")
	}

	var v url.Values
	v, err = query.Values(mp.param)
	if err != nil {
		return err
	}

	if mp.account.AccessToken != "" {
		v.Set("access_token", mp.account.AccessToken)
	}
	if mp.account.ServerHost == "" {
		mp.account.ServerHost = mp_api.ServerHostUniversal
	}
	var apiUrl = fmt.Sprintf("https://%v/%v?%v", mp.account.ServerHost, mp.path, v.Encode())

	body := &bytes.Buffer{}
	w := multipart.NewWriter(body)

	// 用反射遍历 sendData 结构体，构建 multipart form
	rv := reflect.ValueOf(mp.sendData)
	if rv.Kind() == reflect.Ptr {
		rv = rv.Elem()
	}
	if err = buildMultipartForm(w, rv); err != nil {
		_ = w.Close()
		return
	}

	// 关闭`w`令数据从缓冲区刷写入`body`
	if err = w.Close(); err != nil {
		return
	}
	resp, err := client(ctx).Post(apiUrl, w.FormDataContentType(), body)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if mp.res == nil {
		mp.res = &mp_api.MpBaseResp{}
	}
	if err = json.NewDecoder(resp.Body).Decode(mp.res); err != nil {
		return
	}
	rv = reflect.ValueOf(mp.res).Elem()
	for i := 0; i < rv.NumField(); i++ {
		iv := rv.Field(i)
		if iv.Type().String() == "mp_api.MpBaseResp" {
			if iv.FieldByName("ErrCode").Int() != 0 {
				err = errors.New(fmt.Sprintf("%v %v", iv.FieldByName("ErrCode").Int(), iv.FieldByName("ErrMsg").String()))
				return
			}
		}
	}
	bs, has := mp.res.(*mp_api.MpBaseResp)
	if has {
		if bs.ErrCode != 0 {
			err = errors.New(fmt.Sprintf("%v %v", bs.ErrCode, bs.ErrMsg))
		}
	}
	return
}

// buildMultipartForm 用反射遍历结构体字段，构建 multipart form。
// MediaFieldItem 类型的字段使用 CreateFormFile 添加为文件上传字段，
// 其他字段使用 WriteField 添加为普通表单字段。
// fieldName 统一从 form tag 读取。
func buildMultipartForm(w *multipart.Writer, rv reflect.Value) error {
	for i := 0; i < rv.NumField(); i++ {
		field := rv.Type().Field(i)
		fv := rv.Field(i)

		// 处理匿名（嵌入）字段，递归展开
		if field.Anonymous {
			if err := buildMultipartForm(w, fv); err != nil {
				return err
			}
			continue
		}

		// 读取 form tag 作为字段名
		tag := field.Tag.Get("form")
		if tag == "" || tag == "-" {
			continue
		}
		// 处理 omitempty：取逗号前部分作为字段名
		fieldName := strings.Split(tag, ",")[0]

		// 判断是否为 MediaFieldItem 类型 → 文件上传
		if fv.Type() == reflect.TypeOf(mp_api.MediaFieldItem{}) {
			// 检查零值，跳过空文件字段
			if fv.IsZero() {
				continue
			}
			item := fv.Interface().(mp_api.MediaFieldItem)
			fileWriter, err := w.CreateFormFile(fieldName, item.FileName)
			if err != nil {
				return err
			}
			if _, err := io.Copy(fileWriter, item.Reader); err != nil {
				return err
			}
		} else {
			// 普通字段 → WriteField
			// 处理 omitempty
			if strings.Contains(tag, "omitempty") && fv.IsZero() {
				continue
			}
			w.WriteField(fieldName, fmt.Sprintf("%v", fv.Interface()))
		}
	}
	return nil
}
