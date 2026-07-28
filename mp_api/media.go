package mp_api

import "io"

type MediaUploadImgRes struct {
	MpBaseResp
	Url string `json:"url"`
}

type MediaUploadQuery struct {
	Type MediaType `url:"type"`
}
type MediaUploadRes struct {
	MpBaseResp
	MediaId string `json:"media_id"`
}

type MediaUploadReq struct {
	Media MediaFieldItem `form:"media" field:"file"`
}

type MediaFieldItem struct {
	Reader   io.Reader
	FileName string
}
