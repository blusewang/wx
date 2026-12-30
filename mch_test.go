// Copyright 2020 YBCZ, Inc. All rights reserved.
//
// Use of this source code is governed by a MIT license
// that can be found in the LICENSE file in the root of the source
// tree.

package wx

import (
	"reflect"
	"testing"

	"github.com/blusewang/wx/mch_api"
)

func TestMchAccount_NewMchReq(t *testing.T) {
	t.Skip("legacy sample against live WeChat APIs; needs cert fixtures and updated NewMchAccount options")
}

func TestMchAccount_OrderSign(t *testing.T) {
	var data interface{} = &mch_api.PayUnifiedOrderRes{
		MchBaseResponse: mch_api.MchBaseResponse{
			ReturnCode: "ReturnCode",
			ReturnMsg:  "ReturnMsg",
		},
		MchBase: mch_api.MchBase{
			MchId: "MchId",
			AppId: "AppId",
		},
		PrepayId: "24wer",
	}
	vs := reflect.ValueOf(data).Elem()
	vs.FieldByName("MchBase").FieldByName("MchId").Set(reflect.ValueOf("asdf"))
	if got := vs.FieldByName("MchBase").FieldByName("MchId").String(); got != "asdf" {
		t.Fatalf("MchId = %q", got)
	}
}
