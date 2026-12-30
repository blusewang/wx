package mp_api

const (
	// ServiceFreePublishGetArticle 获取已发布图文信息
	// 文档: https://developers.weixin.qq.com/doc/service/api/public/api_freepublishgetarticle.html
	// 示例: a.NewMpReq(mp_api.ServiceFreePublishGetArticle).SendData(data).Bind(&resp).Do(ctx)
	// data: ServiceFreePublishGetArticleData, resp: ServiceFreePublishGetArticleResp
	// 注：本接口使用access_token调用，第三方平台代商家调用时权限集id为7（使用authorizer_access_token）
	// 注：适用范围——公众号为「仅认证」（仅企业主体已认证账号可调用），服务号为「✔」（均可调用）
	ServiceFreePublishGetArticle MpApi = "cgi-bin/freepublish/getarticle"
	// ServiceFreePublishBatchGet 获取已发布的消息列表
	// 文档: https://developers.weixin.qq.com/doc/service/api/public/api_freepublish_batchget.html
	// 示例: a.NewMpReq(mp_api.ServiceFreePublishBatchGet).SendData(data).Bind(&resp).Do(ctx)
	// data: ServiceFreePublishBatchGetData, resp: ServiceFreePublishBatchGetResp
	// 注：本接口使用access_token调用，第三方平台代商家调用时权限集id为7（使用authorizer_access_token）
	// 注：适用范围——公众号为「仅认证」（仅企业主体已认证账号可调用），服务号为「✔」（均可调用）
	ServiceFreePublishBatchGet MpApi = "cgi-bin/freepublish/batchget"
	// ServiceMediaAddMaterial 上传永久素材
	// 文档: https://developers.weixin.qq.com/doc/service/api/material/permanent/api_addmaterial.html
	// 示例: a.NewMpReq(mp_api.ServiceMediaAddMaterial).Query(query).SendData(data).Bind(&resp).Upload(ctx)
	// query: ServiceMediaAddMaterialQuery, data: ServiceMediaAddMaterialReq, resp: ServiceMediaAddMaterialResp
	// 注：本接口使用access_token调用，第三方平台代商家调用时权限集id为11、100（使用authorizer_access_token）
	// 注：适用范围——公众号「✔」、服务号「✔」；素材库上限：图文消息素材、图片素材为100000，其他类型为1000
	// 注：格式大小——图片10M（bmp/png/jpeg/jpg/gif）、语音2M且不超过60s（mp3/wma/wav/amr）、视频10MB（MP4）、缩略图64KB（JPG）
	ServiceMediaAddMaterial MpApi = "cgi-bin/material/add_material"
	// ServiceDraftAdd 新增草稿
	// 文档: https://developers.weixin.qq.com/doc/service/api/draftbox/draftmanage/api_draft_add.html
	// 示例: a.NewMpReq(mp_api.ServiceDraftAdd).SendData(data).Bind(&resp).Do(ctx)
	// data: ServiceDraftAddData, resp: ServiceDraftAddResp
	// 注：本接口使用access_token调用，第三方平台代商家调用时权限集id为11、100（使用authorizer_access_token）
	// 注：适用范围——公众号「✔」、服务号「✔」
	// 注：草稿箱中的素材被群发或发布后会从草稿箱中移除，也可在公众平台官网-草稿箱中查看和管理
	ServiceDraftAdd MpApi = "cgi-bin/draft/add"
)

// ServiceFreePublishGetArticleData 获取已发布图文信息请求参数
// 示例: ServiceFreePublishGetArticleData{ArticleID: "ARTICLE_ID"}
type ServiceFreePublishGetArticleData struct {
	ArticleID string `json:"article_id"` // 要获取的图文article_id（文档原文表述为"要获取的草稿的article_id"）
}

// ServiceFreePublishArticleItem 图文信息项
type ServiceFreePublishArticleItem struct {
	Title              string `json:"title"`                 // 标题
	Author             string `json:"author"`                // 作者
	Digest             string `json:"digest"`                // 图文消息的摘要，仅有单图文消息才有摘要，多图文此处为空；本字段没有填写时，默认抓取正文前54个字
	Content            string `json:"content"`               // 图文消息的具体内容，支持HTML标签，必须少于2万字符、小于1M，且此处会去除JS；涉及图片url必须来源"上传图文消息内的图片获取URL"接口，外部图片url将被过滤。图片消息则仅支持纯文本和部分特殊功能标签（如商品，商品个数不可超过50个）
	ContentSourceURL   string `json:"content_source_url"`    // 图文消息的原文地址，即点击"阅读原文"后的URL
	ThumbMediaID       string `json:"thumb_media_id"`        // 图文消息的封面图片素材id（必须是永久MediaID）
	ThumbURL           string `json:"thumb_url"`             // 图文消息的封面图片URL
	ShowCoverPic       int    `json:"show_cover_pic"`        // 是否显示封面（0:不显示，1:显示）；文档返回参数表未列出该字段，返回示例中存在
	NeedOpenComment    int    `json:"need_open_comment"`     // 是否打开评论（0:不打开（默认），1:打开）
	OnlyFansCanComment int    `json:"only_fans_can_comment"` // 是否粉丝才可评论（0:所有人可评论（默认），1:粉丝才可评论）
	URL                string `json:"url"`                   // 草稿的临时链接
	IsDeleted          bool   `json:"is_deleted"`            // 该图文是否被删除
}

// ServiceFreePublishGetArticleResp 获取已发布图文信息响应
// 错误码: 0=ok, 48001=api unauthorized(api功能未授权，可在「公众平台官网 - 开发者中心页」查看接口权限), 53600=Article ID 无效(无效的文章ID)
// 示例: 单图文时 NewsItem 长度为1；多图文时各图文 Digest 为空
type ServiceFreePublishGetArticleResp struct {
	MpBaseResp
	NewsItem []ServiceFreePublishArticleItem `json:"news_item"` // 图文信息集合
}

// ServiceFreePublishBatchGetData 获取已发布的消息列表请求参数
// 示例: ServiceFreePublishBatchGetData{Offset: 0, Count: 10}
type ServiceFreePublishBatchGetData struct {
	Offset    int `json:"offset"`               // 从全部素材的该偏移位置开始返回，0表示从第一个素材返回
	Count     int `json:"count"`                // 返回素材的数量，取值在1到20之间
	NoContent int `json:"no_content,omitempty"` // 1表示不返回content字段，0表示正常返回（默认为0）
}

// ServiceFreePublishBatchGetItemContent 图文消息内容
type ServiceFreePublishBatchGetItemContent struct {
	NewsItem []ServiceFreePublishArticleItem `json:"news_item"` // 图文内容列表（复用 ServiceFreePublishArticleItem）
}

// ServiceFreePublishBatchGetItem 图文消息条目
type ServiceFreePublishBatchGetItem struct {
	ArticleID  string                                 `json:"article_id"`  // 成功发布的图文消息id
	Content    *ServiceFreePublishBatchGetItemContent `json:"content"`     // 图文消息内容（请求参数no_content=1时不返回）
	UpdateTime int64                                  `json:"update_time"` // 图文消息更新时间
}

// ServiceFreePublishBatchGetResp 获取已发布的消息列表响应
// 错误码: 0=ok(ok是指从不正常变成正常，in a normal state是指本来就正常), 48001=api unauthorized(api功能未授权，可在「公众平台官网 - 开发者中心页」查看接口权限)
// 示例: TotalCount 为成功发布素材总数，Item 长度等于 ItemCount，单次最多20条
type ServiceFreePublishBatchGetResp struct {
	MpBaseResp
	TotalCount int                              `json:"total_count"` // 成功发布素材的总数
	ItemCount  int                              `json:"item_count"`  // 本次调用获取的素材的数量
	Item       []ServiceFreePublishBatchGetItem `json:"item"`        // 图文消息条目列表
}

// ServiceMediaAddMaterialQuery 上传永久素材查询参数
// 示例: ServiceMediaAddMaterialQuery{Type: mp_api.MediaTypeImage}
type ServiceMediaAddMaterialQuery struct {
	Type MediaType `url:"type"` // 媒体类型（image:图片，voice:语音，video:视频，thumb:缩略图）
}

// ServiceMediaAddMaterialDescription 素材描述信息（上传视频素材时需要）
// 示例: ServiceMediaAddMaterialDescription{Title: "视频标题", Introduction: "视频简介"}
type ServiceMediaAddMaterialDescription struct {
	Title        string `json:"title"`        // 视频素材描述标题
	Introduction string `json:"introduction"` // 视频素材描述简介
}

// ServiceMediaAddMaterialReq 上传永久素材请求参数（multipart/form-data，配合 Upload 使用）
// 示例(图片): ServiceMediaAddMaterialReq{Media: MediaFieldItem{Reader: f, FileName: "a.jpg"}}
// 示例(视频): ServiceMediaAddMaterialReq{Media: MediaFieldItem{Reader: f, FileName: "a.mp4"}, Description: `{"title":"标题","introduction":"简介"}`}
// 注：Description 对应文档中的 description 对象，但 mp_req.go 的 buildMultipartForm 对普通字段按 %v 编码，
// 因此这里只能传 JSON 字符串，可 json.Marshal(ServiceMediaAddMaterialDescription{...}) 生成
type ServiceMediaAddMaterialReq struct {
	Media       MediaFieldItem `form:"media" field:"file"`    // 媒体文件标识
	Description string         `form:"description,omitempty"` // 素材描述信息，上传视频素材时需要（JSON字符串）
}

// ServiceMediaAddMaterialResp 上传永久素材响应
// 错误码: 40007=invalid media_id(无效媒体ID)
type ServiceMediaAddMaterialResp struct {
	MpBaseResp
	MediaID string `json:"media_id"` // 新增的永久素材media_id
	URL     string `json:"url"`      // 图片素材URL（仅图片返回，腾讯系域名外使用会被屏蔽）
}

// ServiceDraftAddData 新增草稿请求参数
// 示例: ServiceDraftAddData{Articles: []ServiceDraftArticle{{Title: "标题", Content: "<p>正文</p>", ThumbMediaID: "MEDIA_ID"}}}
type ServiceDraftAddData struct {
	Articles []ServiceDraftArticle `json:"articles"` // 图文素材集合
}

// ServiceDraftArticle 图文素材
// article_type枚举: news=图文消息（不填默认为news）, newspic=图片消息
// 注：title、author 应直接传中文字符串，不要传 Unicode 转义序列，系统会自动处理编码问题
type ServiceDraftArticle struct {
	ArticleType        string                          `json:"article_type,omitempty"`          // 文章类型（news:图文消息（默认），newspic:图片消息）
	Title              string                          `json:"title"`                           // 标题，总长度不超过32个字
	Author             string                          `json:"author,omitempty"`                // 作者，总长度不超过16个字
	Digest             string                          `json:"digest,omitempty"`                // 图文消息的摘要，总长度不超过120个字；仅有单图文消息才有摘要，多图文此处为空；未填写则默认抓取正文前54个字
	Content            string                          `json:"content"`                         // 图文消息的具体内容，大小不可超过2kb，支持HTML标签，必须少于2万字符、小于1M，且此处会去除JS；涉及图片url必须来源"上传图文消息内的图片获取URL"接口，外部图片url将被过滤。图片消息则仅支持纯文本和部分特殊功能标签（如商品，商品个数不可超过50个）
	ContentSourceURL   string                          `json:"content_source_url,omitempty"`    // 图文消息的原文地址，大小不可超过1kb，即点击"阅读原文"后的URL
	ThumbMediaID       string                          `json:"thumb_media_id,omitempty"`        // 图文消息的封面图片素材id（必须是永久MediaID）；article_type为news时必填
	NeedOpenComment    int                             `json:"need_open_comment,omitempty"`     // 是否打开评论（0:不打开（默认），1:打开）
	OnlyFansCanComment int                             `json:"only_fans_can_comment,omitempty"` // 是否粉丝才可评论（0:所有人可评论（默认），1:粉丝才可评论）
	ImageInfo          *ServiceDraftArticleImageInfo   `json:"image_info,omitempty"`            // 图片消息里的图片相关信息；article_type为newspic时必填
	CoverInfo          *ServiceDraftArticleCoverInfo   `json:"cover_info,omitempty"`            // 封面信息，图文消息（news）和图片消息（newspic）均适用
	ProductInfo        *ServiceDraftArticleProductInfo `json:"product_info,omitempty"`          // 商品信息
}

// ServiceDraftArticleImageInfo 图片消息里的图片相关信息
type ServiceDraftArticleImageInfo struct {
	ImageList []ServiceDraftArticleImage `json:"image_list"` // 图片列表，图片数量最多为20张，首张图片即为封面图
}

// ServiceDraftArticleImage 图片列表项
type ServiceDraftArticleImage struct {
	ImageMediaID string `json:"image_media_id"` // 图片消息里的图片素材id（必须是永久MediaID）
}

// ServiceDraftArticleCoverInfo 封面信息
type ServiceDraftArticleCoverInfo struct {
	CropPercentList []ServiceDraftArticleCropPercent `json:"crop_percent_list,omitempty"` // 封面裁剪信息
}

// ServiceDraftArticleCropPercent 封面裁剪信息
// 坐标系: 以图片左上角(0,0)、右下角(1,1)建立平面坐标系，裁剪区域左上角坐标填入x1、y1，右下角坐标填入x2、y2
// ratio枚举: 图文消息（news）仅支持"2.35_1""1_1"；图片消息（newspic）支持"1_1""16_9""2.35_1"
type ServiceDraftArticleCropPercent struct {
	Ratio string `json:"ratio,omitempty"` // 裁剪比例
	X1    string `json:"x1,omitempty"`    // 裁剪区域左上角的横坐标
	Y1    string `json:"y1,omitempty"`    // 裁剪区域左上角的纵坐标
	X2    string `json:"x2,omitempty"`    // 裁剪区域右下角的横坐标
	Y2    string `json:"y2,omitempty"`    // 裁剪区域右下角的纵坐标
}

// ServiceDraftArticleProductInfo 商品信息
type ServiceDraftArticleProductInfo struct {
	FooterProductInfo *ServiceDraftArticleFooterProductInfo `json:"footer_product_info,omitempty"` // 文末插入商品相关信息
}

// ServiceDraftArticleFooterProductInfo 文末插入商品相关信息
type ServiceDraftArticleFooterProductInfo struct {
	ProductKey string `json:"product_key,omitempty"` // 商品key
}

// ServiceDraftAddResp 新增草稿响应
// 错误码: 53404=账号已被限制带货能力(请删除商品后重试), 53405=插入商品信息有误(检查参数及商品状态), 53406=请先开通带货能力
type ServiceDraftAddResp struct {
	MpBaseResp
	MediaID string `json:"media_id"` // 上传后的获取标志（不超过128字符）
}
