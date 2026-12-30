package mp_api

const (
	// ThirdPartyApiStartPushTicket 推送component_verify_ticket
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/thirdparty/authorization/api_start_push_ticket.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApiStartPushTicket).Do(ctx)
	ThirdPartyApiStartPushTicket MpApi = "cgi-bin/component/api_start_push_ticket"
	// ThirdPartyApiToken 获取第三方平台component_access_token
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/thirdparty/authorization/api_component_token.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApiToken).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyApiTokenReq, resp: ThirdPartyApiTokenResp
	ThirdPartyApiToken MpApi = "cgi-bin/component/api_component_token"
	// ThirdPartyApiCreatePreAuthCode 获取预授权码（pre_auth_code），有效期1800秒
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/ticket-token/api_getpreauthcode.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApiCreatePreAuthCode).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyApiCreatePreAuthCodeReq, resp: ThirdPartyApiCreatePreAuthCodeResp
	// 注：本接口使用component_access_token调用
	ThirdPartyApiCreatePreAuthCode MpApi = "cgi-bin/component/api_create_preauthcode"
	// ThirdPartyFastRegisterEnterpriseWeapp 快速注册企业小程序（支持create和query两种action，支持新旧版本）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/register-management/fast-registration-ent/api_fastregisterenterpriseweapp.html
	// 创建示例: a.NewMpReq(mp_api.ThirdPartyFastRegisterEnterpriseWeapp).Query(map[string]string{"action": "create"}).SendData(data).Bind(&resp).Do(ctx)
	// 查询示例: a.NewMpReq(mp_api.ThirdPartyFastRegisterEnterpriseWeapp).Query(map[string]string{"action": "query"}).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyFastRegisterEnterpriseWeappCreateData/ThirdPartyFastRegisterEnterpriseWeappQueryData, resp: ThirdPartyFastRegisterEnterpriseWeappResp
	// 注：本接口使用component_access_token调用，新版本new_version参数必须填true
	ThirdPartyFastRegisterEnterpriseWeapp MpApi = "wxa/component/fastregisterenterpriseweapp"
	// ThirdPartyApiQueryAuth 使用授权码换取授权信息
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/thirdparty/authorization/api_query_auth.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApiQueryAuth).Query(query).Bind(&resp).Do(ctx)
	// query: ThirdPartyApiQueryAuthQuery, resp: ThirdPartyQueryAuthResp
	ThirdPartyApiQueryAuth MpApi = "cgi-bin/component/api_query_auth"
	// ThirdPartyApiAuthorizerToken 获取授权方的authorizer_access_token
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/thirdparty/authorization/api_authorizer_token.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApiAuthorizerToken).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyApiAuthorizerTokenReq, resp: ThirdPartyApiAuthorizerTokenResp
	ThirdPartyApiAuthorizerToken MpApi = "cgi-bin/component/api_authorizer_token"
	// ThirdPartyJsCode2Session 第三方平台代小程序登录，获取session_key和openid
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/login/api_thirdpartycode2session.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyJsCode2Session).Query(query).Bind(&resp).NoAccessToken().Do(ctx)
	// query: ThirdPartyJsCode2SessionQuery, resp: ThirdPartyJsCode2SessionResp
	ThirdPartyJsCode2Session MpApi = "sns/component/jscode2session"
	// ThirdPartyGetAccountBasicInfo 获取小程序/公众号基本信息
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_getaccountbasicinfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetAccountBasicInfo).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetAccountBasicInfoResp
	ThirdPartyGetAccountBasicInfo MpApi = "cgi-bin/account/getaccountbasicinfo"
	// ThirdPartyCheckNickName 检测小程序名称是否符合规则
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_checknickname.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyCheckNickName).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyCheckNickNameData, resp: ThirdPartyCheckNickNameResp
	ThirdPartyCheckNickName MpApi = "cgi-bin/wxverify/checkwxverifynickname"
	// ThirdPartySetNickName 设置小程序名称（名称未命中关键词则直接成功，命中则需审核）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_setnickname.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetNickName).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartySetNickNameData, resp: ThirdPartySetNickNameResp
	// 注：本接口使用authorizer_access_token调用，权限集id为30
	ThirdPartySetNickName MpApi = "wxa/setnickname"
	// ThirdPartyGetNickNameStatus 查询小程序名称审核状态
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_getnicknamestatus.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetNickNameStatus).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetNickNameStatusData, resp: ThirdPartyGetNickNameStatusResp
	// 注：本接口使用authorizer_access_token调用，权限集id为30
	ThirdPartyGetNickNameStatus MpApi = "wxa/api_wxa_querynickname"
	// ThirdPartyUploadAuthMaterial 小程序认证上传补充材料
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/weapp-wxverify/api_secwxaapi_uploadauthmaterial.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyUploadAuthMaterial).SendFile(data).Bind(&resp).Upload(ctx)
	// data: MediaUploadReq, resp: ThirdPartyUploadAuthMaterialResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18，支持PNG/JPEG/JPG/GIF格式，不超过2M
	ThirdPartyUploadAuthMaterial MpApi = "wxa/sec/uploadauthmaterial"
	// ThirdPartyWxaAuth 小程序认证（支持创建认证任务和打回重审）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/weapp-wxverify/api_secwxaapi_wxaauth.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyWxaAuth).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyWxaAuthData, resp: ThirdPartyWxaAuthResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18，认证任务需24小时内完成授权与支付
	ThirdPartyWxaAuth MpApi = "wxa/sec/wxaauth"
	// ThirdPartyQueryAuthProgress 小程序认证进度查询
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/weapp-wxverify/api_secwxaapi_queryauth.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryAuthProgress).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyQueryAuthProgressData, resp: ThirdPartyQueryAuthProgressResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18
	ThirdPartyQueryAuthProgress MpApi = "wxa/sec/queryauth"
	// ThirdPartyWxaReauth 小程序认证重新提审（认证打回后重新提交审核）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/weapp-wxverify/api_secwxaapi_reauth.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyWxaReauth).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyWxaAuthData, resp: ThirdPartyWxaAuthResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18，taskid为必填，仅当apply_status=3(打回重填)时可调用
	ThirdPartyWxaReauth MpApi = "wxa/sec/reauth"
	// ThirdPartyAuthIdentityTree 查询个人认证身份选项列表
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/weapp-wxverify/api_secwxaapi_authidentitytree.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyAuthIdentityTree).Bind(&resp).Do(ctx)
	// resp: ThirdPartyAuthIdentityTreeResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18，GET请求，无请求体
	ThirdPartyAuthIdentityTree MpApi = "wxa/sec/authidentitytree"
	// ThirdPartySetHeadImage 修改小程序头像
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_setheadimage.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetHeadImage).SendData(data).Do(ctx)
	// data: ThirdPartySetHeadImageData
	ThirdPartySetHeadImage MpApi = "cgi-bin/account/modifyheadimage"
	// ThirdPartySetSignature 设置小程序介绍（功能介绍）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_setsignature.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetSignature).SendData(data).Do(ctx)
	// data: ThirdPartySetSignatureData
	ThirdPartySetSignature MpApi = "cgi-bin/account/modifysignature"
	// ThirdPartyGetOrderPathInfo 获取订单页path信息
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_getorderpathinfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetOrderPathInfo).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetOrderPathInfoData, resp: ThirdPartyGetOrderPathInfoResp
	ThirdPartyGetOrderPathInfo MpApi = "wxa/security/getorderpathinfo"
	// ThirdPartyApplySetOrderPathInfo 申请设置订单页path信息（使用component_access_token）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/basic-info-management/api_applysetorderpathinfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApplySetOrderPathInfo).SendData(data).Do(ctx)
	// data: ThirdPartyApplySetOrderPathInfoData
	ThirdPartyApplySetOrderPathInfo MpApi = "wxa/security/applysetorderpathinfo"
	// ThirdPartyGetAllCategories 获取可设置的所有类目
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_getallcategories.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetAllCategories).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetAllCategoriesResp
	ThirdPartyGetAllCategories MpApi = "cgi-bin/wxopen/getallcategories"
	// ThirdPartyGetSettingCategories 获取已设置的所有类目
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_getsettingcategories.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetSettingCategories).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetSettingCategoriesResp
	ThirdPartyGetSettingCategories MpApi = "cgi-bin/wxopen/getcategory"
	// ThirdPartyGetAllCategoriesByType 获取不同类型主体可设置的类目
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_getallcategoriesbytype.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetAllCategoriesByType).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetAllCategoriesByTypeData, resp: ThirdPartyGetAllCategoriesResp
	ThirdPartyGetAllCategoriesByType MpApi = "cgi-bin/wxopen/getcategoriesbytype"
	// ThirdPartyAddCategory 添加类目
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_addcategory.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyAddCategory).SendData(data).Do(ctx)
	// data: ThirdPartyAddCategoryData
	ThirdPartyAddCategory MpApi = "cgi-bin/wxopen/addcategory"
	// ThirdPartyDeleteCategory 删除类目
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_deletecategory.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyDeleteCategory).SendData(data).Do(ctx)
	// data: ThirdPartyDeleteCategoryData
	ThirdPartyDeleteCategory MpApi = "cgi-bin/wxopen/deletecategory"
	// ThirdPartyGetAllCategoryName 获取类目名称信息（已设置的二级类目及三级类目）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_getallcategoryname.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetAllCategoryName).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetAllCategoryNameResp
	ThirdPartyGetAllCategoryName MpApi = "wxa/get_category"
	// ThirdPartyModifyCategory 修改类目资质信息（仅审核失败的类目允许修改）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/category-management/api_modifycategory.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyModifyCategory).SendData(data).Do(ctx)
	// data: ThirdPartyModifyCategoryData
	ThirdPartyModifyCategory MpApi = "cgi-bin/wxopen/modifycategory"
	// ThirdPartyGetPrivacySetting 获取小程序用户隐私保护指引
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/privacy-management/api_getprivacysetting.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetPrivacySetting).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetPrivacySettingData, resp: ThirdPartyGetPrivacySettingResp
	ThirdPartyGetPrivacySetting MpApi = "cgi-bin/component/getprivacysetting"
	// ThirdPartyUploadPrivacySetting 上传自定义小程序用户隐私保护指引（txt文件）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/privacy-management/api_uploadprivacysetting.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyUploadPrivacySetting).SendData(data).Bind(&resp).Upload(ctx)
	// data: ThirdPartyUploadPrivacySettingReq , resp: ThirdPartyUploadPrivacySettingResp
	ThirdPartyUploadPrivacySetting MpApi = "cgi-bin/component/uploadprivacyextfile"
	// ThirdPartySetPrivacySetting 设置小程序用户隐私保护指引
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/privacy-management/api_setprivacysetting.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetPrivacySetting).SendData(data).Do(ctx)
	// data: ThirdPartySetPrivacySettingData
	ThirdPartySetPrivacySetting MpApi = "cgi-bin/component/setprivacysetting"
	// ThirdPartyGetEffectiveServerDomain 获取发布后生效服务器域名列表
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_geteffectiveserverdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetEffectiveServerDomain).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetEffectiveServerDomainResp
	ThirdPartyGetEffectiveServerDomain MpApi = "wxa/get_effective_domain"
	// ThirdPartyGetEffectiveJumpDomain 获取发布后生效业务域名列表
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_geteffectivejumpdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetEffectiveJumpDomain).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetEffectiveJumpDomainResp
	ThirdPartyGetEffectiveJumpDomain MpApi = "wxa/get_effective_webviewdomain"
	// ThirdPartyGetPrefetchDomain 获取DNS预解析域名（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_getprefetchdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetPrefetchDomain).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetPrefetchDomainResp
	ThirdPartyGetPrefetchDomain MpApi = "wxa/get_prefetchdnsdomain"
	// ThirdPartyGetJumpDomainConfirmFile 获取业务域名校验文件
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_getjumpdomainconfirmfile.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetJumpDomainConfirmFile).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetJumpDomainConfirmFileResp
	ThirdPartyGetJumpDomainConfirmFile MpApi = "wxa/get_webviewdomain_confirmfile"
	// ThirdPartyModifyServerDomain 配置小程序服务器域名（支持add/delete/set/get操作）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_modifyserverdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyModifyServerDomain).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyModifyServerDomainData, resp: ThirdPartyModifyServerDomainResp
	ThirdPartyModifyServerDomain MpApi = "wxa/modify_domain"
	// ThirdPartyModifyWebviewDomain 配置小程序业务域名（支持add/delete/set/get操作）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_modifyjumpdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyModifyWebviewDomain).SendData(data).Do(ctx)
	// data: ThirdPartyModifyWebviewDomainData
	ThirdPartyModifyWebviewDomain MpApi = "wxa/setwebviewdomain"
	// ThirdPartyModifyServerDomainDirectly 快速配置小程序服务器域名（支持add/delete/set/get操作，无需先配置到第三方平台）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_modifyserverdomaindirectly.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyModifyServerDomainDirectly).SendData(data).Do(ctx)
	// data: ThirdPartyModifyServerDomainData
	ThirdPartyModifyServerDomainDirectly MpApi = "wxa/modify_domain_directly"
	// ThirdPartyModifyJumpDomainDirectly 快速配置小程序业务域名（支持add/delete/set/get操作，无需先配置到第三方平台）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_modifyjumpdomaindirectly.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyModifyJumpDomainDirectly).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyModifyWebviewDomainData, resp: ThirdPartyModifyJumpDomainDirectlyResp
	ThirdPartyModifyJumpDomainDirectly MpApi = "wxa/setwebviewdomain_directly"
	// ThirdPartySetPrefetchDomain 设置DNS预解析域名
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/domain-management/api_setprefetchdomain.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetPrefetchDomain).SendData(data).Do(ctx)
	// data: ThirdPartySetPrefetchDomainData
	ThirdPartySetPrefetchDomain MpApi = "wxa/set_prefetchdnsdomain"
	// ThirdPartyGetIcpEntranceInfo 获取小程序备案状态及驳回原因（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_geticpentranceinfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetIcpEntranceInfo).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetIcpEntranceInfoResp
	ThirdPartyGetIcpEntranceInfo MpApi = "wxa/icp/get_icp_entrance_info"
	// ThirdPartyQueryIcpVerifyTask 查询人脸核身任务状态
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/wxverifyicp/api_queryicpverifytask.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpVerifyTask).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyQueryIcpVerifyTaskData, resp: ThirdPartyQueryIcpVerifyTaskResp
	ThirdPartyQueryIcpVerifyTask MpApi = "wxa/icp/query_icp_verifytask"
	// ThirdPartyQueryAuthAndIcp 查询小程序认证及备案进度
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/wxverifyicp/api_queryauthandicp.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryAuthAndIcp).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyQueryAuthAndIcpData, resp: ThirdPartyQueryAuthAndIcpResp
	ThirdPartyQueryAuthAndIcp MpApi = "wxa/sec/query_auth_and_icp"
	// ThirdPartyCreateIcpVerifyTask 发起小程序管理员人脸核身
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/wxverifyicp/api_createicpverifytask.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyCreateIcpVerifyTask).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyCreateIcpVerifyTaskData, resp: ThirdPartyCreateIcpVerifyTaskResp
	ThirdPartyCreateIcpVerifyTask MpApi = "wxa/icp/create_icp_verifytask"
	// ThirdPartySubmitAuthAndIcp 申请小程序认证及备案
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/wxverifyicp/api_submitauthandicp.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySubmitAuthAndIcp).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartySubmitAuthAndIcpData, resp: ThirdPartySubmitAuthAndIcpResp
	ThirdPartySubmitAuthAndIcp MpApi = "wxa/sec/submit_auth_and_icp"
	// ThirdPartyUploadIcpMedia 上传小程序备案媒体材料（multipart/form-data格式）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_uploadicpmedia.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyUploadIcpMedia).SendData(data).Bind(&resp).Upload(ctx)
	// data: ThirdPartyUploadIcpMediaReq, resp: ThirdPartyUploadIcpMediaResp
	ThirdPartyUploadIcpMedia MpApi = "wxa/icp/upload_icp_media"
	// ThirdPartyCancelApplyIcpFiling 撤回小程序备案申请（POST请求，无请求参数）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_cancelapplyicpfiling.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyCancelApplyIcpFiling).Do(ctx)
	ThirdPartyCancelApplyIcpFiling MpApi = "wxa/icp/cancel_apply_icp_filing"
	// ThirdPartyApplyIcpFiling 申请小程序备案
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_applyicpfiling.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyApplyIcpFiling).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyApplyIcpFilingData, resp: ThirdPartyApplyIcpFilingResp
	ThirdPartyApplyIcpFiling MpApi = "wxa/icp/apply_icp_filing"
	// ThirdPartyCancelIcpFiling 注销小程序备案
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_cancelicpfiling.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyCancelIcpFiling).SendData(data).Do(ctx)
	// data: ThirdPartyCancelIcpFilingData
	ThirdPartyCancelIcpFiling MpApi = "wxa/icp/cancel_icp_filing"
	// ThirdPartyGetOnlineIcpOrder 获取小程序已备案详情（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_getonlineicporder.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetOnlineIcpOrder).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetOnlineIcpOrderResp
	ThirdPartyGetOnlineIcpOrder MpApi = "wxa/icp/get_online_icp_order"
	// ThirdPartyQueryIcpServiceContentTypes 获取小程序服务内容类型（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_queryicpservicecontenttypes.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpServiceContentTypes).Bind(&resp).Do(ctx)
	// resp: ThirdPartyQueryIcpServiceContentTypesResp
	ThirdPartyQueryIcpServiceContentTypes MpApi = "wxa/icp/query_icp_service_content_types"
	// ThirdPartyQueryIcpCertificateTypes 获取证件类型（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_queryicpcertificatetypes.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpCertificateTypes).Bind(&resp).Do(ctx)
	// resp: ThirdPartyQueryIcpCertificateTypesResp
	ThirdPartyQueryIcpCertificateTypes MpApi = "wxa/icp/query_icp_certificate_types"
	// ThirdPartyQueryIcpDistrictCode 获取区域信息（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_queryicpdistrictcode.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpDistrictCode).Bind(&resp).Do(ctx)
	// resp: ThirdPartyQueryIcpDistrictCodeResp
	ThirdPartyQueryIcpDistrictCode MpApi = "wxa/icp/query_icp_district_code"
	// ThirdPartyQueryIcpSubjectTypes 获取单位性质（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_queryicpsubjecttypes.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpSubjectTypes).Bind(&resp).Do(ctx)
	// resp: ThirdPartyQueryIcpSubjectTypesResp
	ThirdPartyQueryIcpSubjectTypes MpApi = "wxa/icp/query_icp_subject_types"
	// ThirdPartyQueryIcpNrlxTypes 获取前置审批项类型（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record/api_queryicpnrlxtypes.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyQueryIcpNrlxTypes).Bind(&resp).Do(ctx)
	// resp: ThirdPartyQueryIcpNrlxTypesResp
	// 注：本接口使用authorizer_access_token调用，权限集id为18、156，返回结果会不定期更新，切勿长期保存或硬编码
	ThirdPartyQueryIcpNrlxTypes MpApi = "wxa/icp/query_icp_nrlx_types"
	// ThirdPartyGetCodePage 获取已上传的代码页面列表（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getcodepage.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetCodePage).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetCodePageResp
	ThirdPartyGetCodePage MpApi = "wxa/get_page"
	// ThirdPartyCommit 上传代码并生成体验版（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_commit.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyCommit).SendData(data).Do(ctx)
	// data: ThirdPartyCommitData
	ThirdPartyCommit MpApi = "wxa/commit"
	// ThirdPartySubmitAudit 提交代码审核（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_submitaudit.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySubmitAudit).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartySubmitAuditData, resp: ThirdPartySubmitAuditResp
	ThirdPartySubmitAudit MpApi = "wxa/submit_audit"
	// ThirdPartyGetAuditStatus 查询审核单状态（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getauditstatus.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetAuditStatus).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetAuditStatusData, resp: ThirdPartyGetAuditStatusResp
	ThirdPartyGetAuditStatus MpApi = "wxa/get_auditstatus"
	// ThirdPartyUndoAudit 撤回代码审核（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_undoaudit.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyUndoAudit).Do(ctx)
	ThirdPartyUndoAudit MpApi = "wxa/undocodeaudit"
	// ThirdPartyRelease 发布已通过审核的小程序（POST请求，请求体为空对象{}）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_release.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyRelease).SendData(map[string]interface{}{}).Do(ctx)
	ThirdPartyRelease MpApi = "wxa/release"
	// ThirdPartySetVisitStatus 设置小程序服务状态（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_setvisitstatus.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetVisitStatus).SendData(data).Do(ctx)
	// data: ThirdPartySetVisitStatusData
	ThirdPartySetVisitStatus MpApi = "wxa/change_visitstatus"
	// ThirdPartyGetVisitStatus 查询小程序服务状态（POST请求，请求体为空对象{}）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getvisitstatus.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetVisitStatus).SendData(map[string]interface{}{}).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetVisitStatusResp
	ThirdPartyGetVisitStatus MpApi = "wxa/getvisitstatus"
	// ThirdPartySetSupportVersion 设置最低基础库版本（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_setsupportversion.html
	// 示例: a.NewMpReq(mp_api.ThirdPartySetSupportVersion).SendData(data).Do(ctx)
	// data: ThirdPartySetSupportVersionData
	ThirdPartySetSupportVersion MpApi = "cgi-bin/wxopen/setweappsupportversion"
	// ThirdPartyGetVersionInfo 查询小程序版本信息（POST请求，请求体为空对象{}）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getversioninfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetVersionInfo).SendData(map[string]interface{}{}).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetVersionInfoResp
	ThirdPartyGetVersionInfo MpApi = "wxa/getversioninfo"
	// ThirdPartyGetLatestAuditStatus 查询最新一次审核单状态（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getlatestauditstatus.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetLatestAuditStatus).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetLatestAuditStatusResp
	ThirdPartyGetLatestAuditStatus MpApi = "wxa/get_latest_auditstatus"
	// ThirdPartyUploadMediaToCodeAudit 上传提审素材（POST请求，multipart/form-data方式上传文件）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_uploadmediatocodeaudit.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyUploadMediaToCodeAudit).SendData(data).Bind(&resp).Upload(ctx)
	// data: MediaUploadReq, resp: ThirdPartyUploadMediaToCodeAuditResp
	ThirdPartyUploadMediaToCodeAudit MpApi = "wxa/uploadmedia"
	// ThirdPartyGetCodePrivacyInfo 获取隐私接口检测结果（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/code-management/api_getcodeprivacyinfo.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetCodePrivacyInfo).Bind(&resp).Do(ctx)
	// resp: ThirdPartyGetCodePrivacyInfoResp
	ThirdPartyGetCodePrivacyInfo MpApi = "wxa/security/get_code_privacy_info"
	// ThirdPartyGetIllegalRecords 获取小程序违规处罚记录（POST请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/miniprogram-management/record-management/api_getillegalrecords.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetIllegalRecords).SendData(data).Bind(&resp).Do(ctx)
	// data: ThirdPartyGetIllegalRecordsData, resp: ThirdPartyGetIllegalRecordsResp
	ThirdPartyGetIllegalRecords MpApi = "wxa/getillegalrecords"
	// ThirdPartyGetTemplateList 获取模板库中的模板列表（GET请求）
	// 文档: https://developers.weixin.qq.com/doc/oplatform/openApi/thirdparty-management/template-management/api_gettemplatelist.html
	// 示例: a.NewMpReq(mp_api.ThirdPartyGetTemplateList).Query(query).Bind(&resp).Do(ctx)
	// query: ThirdPartyGetTemplateListQuery, resp: ThirdPartyGetTemplateListResp
	// 注：本接口仅支持第三方平台使用component_access_token调用，请求方式为GET（切勿使用POST）
	ThirdPartyGetTemplateList MpApi = "wxa/gettemplatelist"
)

// ThirdPartyApiTokenReq 获取第三方平台component_access_token请求参数
// 示例: ThirdPartyApiTokenReq{ComponentAppid: "appid", ComponentAppsecret: "secret", ComponentVerifyTicket: "ticket"}
type ThirdPartyApiTokenReq struct {
	ComponentAppid        string `json:"component_appid"`         // 第三方平台appid
	ComponentAppsecret    string `json:"component_appsecret"`     // 第三方平台appsecret
	ComponentVerifyTicket string `json:"component_verify_ticket"` // ticket
}

// ThirdPartyApiCreatePreAuthCodeReq 获取预授权码请求参数
// 示例: ThirdPartyApiCreatePreAuthCodeReq{ComponentAppid: "wx1234567890abcdef"}
type ThirdPartyApiCreatePreAuthCodeReq struct {
	ComponentAppid string `json:"component_appid"` // 第三方平台appid
}

// ThirdPartyApiCreatePreAuthCodeResp 获取预授权码响应
type ThirdPartyApiCreatePreAuthCodeResp struct {
	MpBaseResp
	PreAuthCode string `json:"pre_auth_code"` // 预授权码
	ExpiresIn   int    `json:"expires_in"`    // 有效期，单位：秒（通常为1800秒）
}

// ThirdPartyFastRegisterEnterpriseWeappCreateData 快速注册企业小程序（创建）请求参数
// code_type枚举: 1=统一社会信用代码(18位), 2=组织机构代码(9位), 3=营业执照注册号(15位)
// 新版本new_version=true时，code_type、legal_persona_openid、legal_persona_name为非必填
// 示例(新版本): ThirdPartyFastRegisterEnterpriseWeappCreateData{Name: "腾讯科技", Code: "91110000MA00000000", ComponentPhone: "13800138000", NewVersion: true}
// 示例(旧版本): ThirdPartyFastRegisterEnterpriseWeappCreateData{Name: "腾讯科技", Code: "91110000MA00000000", CodeType: 1, LegalPersonaOpenid: "openid", LegalPersonaName: "张三", ComponentPhone: "13800138000", NewVersion: false}
type ThirdPartyFastRegisterEnterpriseWeappCreateData struct {
	Name               string `json:"name"`                 // 企业名（需与工商部门登记信息一致）；如果是"无主体名称个体工商户"则填"个体户+法人姓名"，例如"个体户张三"
	Code               string `json:"code"`                 // 企业代码，只支持统一社会信用代码
	CodeType           int    `json:"code_type,omitempty"`  // 企业代码类型（new_version=false时必填）
	LegalPersonaOpenid string `json:"legal_persona_openid"` // 法人openid（new_version=false时必填）
	LegalPersonaName   string `json:"legal_persona_name"`   // 法人姓名（new_version=false时必填）
	ComponentPhone     string `json:"component_phone"`      // 第三方联系电话（必填）
	NewVersion         bool   `json:"new_version"`          // 是否使用新版本（不填默认为false，新版本必须填true）
}

// ThirdPartyFastRegisterEnterpriseWeappQueryData 快速注册企业小程序（查询）请求参数
// 示例(新版本): ThirdPartyFastRegisterEnterpriseWeappQueryData{TaskID: "6xxxxxxc209d", NewVersion: true}
// 示例(旧版本): ThirdPartyFastRegisterEnterpriseWeappQueryData{TaskID: "6xxxxxxc209d"}
type ThirdPartyFastRegisterEnterpriseWeappQueryData struct {
	TaskID     string `json:"taskid"`      // 创建任务成功时返回的taskid
	NewVersion bool   `json:"new_version"` // 是否使用新版本（不填默认为false，新版本必须填true）
}

// ThirdPartyFastRegisterEnterpriseWeappResp 快速注册企业小程序响应
// status枚举: 0=生成任务, 1=任务超时, 2=任务已被用户拒绝, 3=用户同意创建, 4=已经发起人脸流程,
// 5=人脸认证失败, 6=人脸认证ok, 7=人脸认证后已提交手机号码下发验证码, 8=手机验证失败,
// 9=手机验证成功, 10=手机号验证成功后提交了创建, 11=创建失败, 12=创建成功, 13=企业信息验证通过,
// 14=企业信息验证不通过, 1001-1008=各类上限/黑名单限制
type ThirdPartyFastRegisterEnterpriseWeappResp struct {
	MpBaseResp
	TaskID       string `json:"taskid"`        // 任务id，后续query查询需要用到
	AuthorizeURL string `json:"authorize_url"` // 给用户扫码认证的验证url
	Status       int    `json:"status"`        // 任务状态
}

// ThirdPartyApiAuthorizerTokenReq 获取授权方authorizer_access_token请求参数
// 示例: ThirdPartyApiAuthorizerTokenReq{ComponentAppid: "appid", AuthorizerAppid: "auth_appid", AuthorizerRefreshToken: "refresh_token"}
type ThirdPartyApiAuthorizerTokenReq struct {
	ComponentAppid         string `json:"component_appid"`          // 第三方平台appid
	AuthorizerAppid        string `json:"authorizer_appid"`         // 授权方appid
	AuthorizerRefreshToken string `json:"authorizer_refresh_token"` // 授权方刷新令牌
}

// ThirdPartyApiQueryAuthQuery 使用授权码换取授权信息请求参数
// 示例: ThirdPartyApiQueryAuthQuery{ComponentAppid: "appid", AuthorizationCode: "code"}
type ThirdPartyApiQueryAuthQuery struct {
	ComponentAppid    string `url:"component_appid"`    // 第三方平台appid
	AuthorizationCode string `url:"authorization_code"` // 授权码
}

// ThirdPartyAuthFuncscopeCategory 权限集信息
type ThirdPartyAuthFuncscopeCategory struct {
	FuncscopeCategory struct {
		Id   int    `json:"id"`   // 权限集id
		Type int    `json:"type"` // 权限集类型
		Name string `json:"name"` // 权限集名称
		Desc string `json:"desc"` // 权限集描述
	} `json:"funcscope_category"`
}

// ThirdPartyQueryAuthResp 使用授权码换取授权信息响应
type ThirdPartyQueryAuthResp struct {
	MpBaseResp
	AuthorizationInfo struct {
		AuthorizerAppid        string                            `json:"authorizer_appid"`         // 授权方appid
		AuthorizerAccessToken  string                            `json:"authorizer_access_token"`  // 授权方接口调用凭据
		ExpiresIn              int                               `json:"expires_in"`               // 有效期，单位秒
		AuthorizerRefreshToken string                            `json:"authorizer_refresh_token"` // 授权方刷新令牌
		FuncInfo               []ThirdPartyAuthFuncscopeCategory `json:"func_info"`                // 权限集列表
	} `json:"authorization_info"`
}

// ThirdPartyApiAuthorizerTokenResp 获取授权方令牌响应
type ThirdPartyApiAuthorizerTokenResp struct {
	MpBaseResp
	AuthorizerAccessToken  string `json:"authorizer_access_token"`  // 授权方接口调用凭据
	ExpiresIn              int    `json:"expires_in"`               // 有效期，单位秒
	AuthorizerRefreshToken string `json:"authorizer_refresh_token"` // 授权方刷新令牌
}

// ThirdPartyJsCode2SessionQuery 第三方平台代小程序登录请求参数
type ThirdPartyJsCode2SessionQuery struct {
	Appid                string `url:"appid"`                  // 小程序的AppID
	GrantType            string `url:"grant_type"`             // 填authorization_code
	ComponentAppid       string `url:"component_appid"`        // 第三方平台appid
	ComponentAccessToken string `url:"component_access_token"` // 第三方平台的component_access_token
	JsCode               string `url:"js_code"`                // wx.login获取的code
}

// ThirdPartyJsCode2SessionResp 第三方平台代小程序登录响应
type ThirdPartyJsCode2SessionResp struct {
	MpBaseResp
	SessionKey string  `json:"session_key"` // 会话密钥
	Unionid    *string `json:"unionid"`     // 用户在开放平台的唯一标识符
	Openid     string  `json:"openid"`      // 用户唯一标识
}

// ThirdPartyWxVerifyInfo 微信认证信息
type ThirdPartyWxVerifyInfo struct {
	QualificationVerify   bool  `json:"qualification_verify"`               // 是否资质认证
	NamingVerify          bool  `json:"naming_verify"`                      // 是否名称认证
	AnnualReview          bool  `json:"annual_review,omitempty"`            // 是否需要年审
	AnnualReviewBeginTime int64 `json:"annual_review_begin_time,omitempty"` // 年审开始时间戳
	AnnualReviewEndTime   int64 `json:"annual_review_end_time,omitempty"`   // 年审截止时间戳
}

// ThirdPartySignatureInfo 功能介绍信息
type ThirdPartySignatureInfo struct {
	Signature       string `json:"signature"`         // 功能介绍
	ModifyUsedCount int64  `json:"modify_used_count"` // 功能介绍已使用修改次数（本月）
	ModifyQuota     int64  `json:"modify_quota"`      // 功能介绍修改次数总额度（本月）
}

// ThirdPartyHeadImageInfo 头像信息
type ThirdPartyHeadImageInfo struct {
	HeadImageUrl    string `json:"head_image_url"`    // 头像url
	ModifyUsedCount int64  `json:"modify_used_count"` // 头像已使用修改次数（本年）
	ModifyQuota     int64  `json:"modify_quota"`      // 头像修改次数总额度（本年）
}

// ThirdPartyNicknameInfo 名称信息
type ThirdPartyNicknameInfo struct {
	Nickname        string `json:"nickname"`          // 小程序/公众号账号名称
	ModifyUsedCount int64  `json:"modify_used_count"` // 名称已使用修改次数（本年）
	ModifyQuota     int64  `json:"modify_quota"`      // 名称修改次数总额度（本年）
}

// ThirdPartyGetAccountBasicInfoResp 获取小程序/公众号基本信息响应
type ThirdPartyGetAccountBasicInfoResp struct {
	MpBaseResp
	Appid             string                   `json:"appid"`                // 账号appid
	AccountType       int64                    `json:"account_type"`         // 账号类型（1：订阅号，2：服务号，3：小程序）
	PrincipalType     int64                    `json:"principal_type"`       // 主体类型（0：个人，1：企业，2：媒体，3：政府，4：其他组织）
	PrincipalName     string                   `json:"principal_name"`       // 主体名称
	RealnameStatus    int64                    `json:"realname_status"`      // 实名验证状态（1：成功，2：验证中，3：失败）
	WxVerifyInfo      *ThirdPartyWxVerifyInfo  `json:"wx_verify_info"`       // 微信认证信息
	SignatureInfo     *ThirdPartySignatureInfo `json:"signature_info"`       // 功能介绍信息
	HeadImageInfo     *ThirdPartyHeadImageInfo `json:"head_image_info"`      // 头像信息
	Nickname          string                   `json:"nickname"`             // 小程序名称
	RegisteredCountry int64                    `json:"registered_country"`   // 注册国家
	NicknameInfo      *ThirdPartyNicknameInfo  `json:"nickname_info"`        // 名称信息
	Credential        string                   `json:"credential,omitempty"` // 非个人主体时返回的企业/政府/其他组织代号
	CustomerType      int64                    `json:"customer_type"`        // 认证类型（0：未认证，1：企业，2：企业媒体，3：政府，4：非盈利组织，5：民营非企业，6：盈利组织，8：社会团体，9：事业媒体，11：事业单位，12：个体工商户，14：海外企业，15：个人）
}

// ThirdPartyCheckNickNameData 检测小程序名称请求参数
// 示例: ThirdPartyCheckNickNameData{NickName: "腾讯"}
type ThirdPartyCheckNickNameData struct {
	NickName string `json:"nick_name"` // 名称（昵称）
}

// ThirdPartyCheckNickNameResp 检测小程序名称响应
type ThirdPartyCheckNickNameResp struct {
	MpBaseResp
	HitCondition bool   `json:"hit_condition"` // 是否命中关键字策略
	Wording      string `json:"wording"`       // 命中关键字的说明描述
}

// ThirdPartySetNickNameData 设置小程序名称请求参数
// 示例: ThirdPartySetNickNameData{NickName: "XXX公司", IdCard: "media_id", License: "media_id"}
// 注：个人号需提供id_card，组织号需提供license，其他证明材料根据需要提供
type ThirdPartySetNickNameData struct {
	NickName          string `json:"nick_name"`            // 昵称，不支持包含"小程序"关键字的昵称
	IdCard            string `json:"id_card"`              // 身份证照片mediaid，个人号必填
	License           string `json:"license"`              // 组织机构代码证或营业执照mediaid，组织号必填
	NamingOtherStuff1 string `json:"naming_other_stuff_1"` // 其他证明材料mediaid
	NamingOtherStuff2 string `json:"naming_other_stuff_2"` // 其他证明材料mediaid
	NamingOtherStuff3 string `json:"naming_other_stuff_3"` // 其他证明材料mediaid
	NamingOtherStuff4 string `json:"naming_other_stuff_4"` // 其他证明材料mediaid
	NamingOtherStuff5 string `json:"naming_other_stuff_5"` // 其他证明材料mediaid
}

// ThirdPartySetNickNameResp 设置小程序名称响应
// 注：若接口未返回audit_id，说明名称已直接设置成功，无需审核
type ThirdPartySetNickNameResp struct {
	MpBaseResp
	Wording string `json:"wording"`  // 材料说明
	AuditID int64  `json:"audit_id"` // 审核单id，用于查询改名审核状态
}

// ThirdPartyGetNickNameStatusData 查询小程序名称审核状态请求参数
// 示例: ThirdPartyGetNickNameStatusData{AuditID: 12345}
type ThirdPartyGetNickNameStatusData struct {
	AuditID int64 `json:"audit_id"` // 审核单id，由设置名称接口返回
}

// ThirdPartyGetNickNameStatusResp 查询小程序名称审核状态响应
// audit_stat枚举: 1=审核中, 2=审核失败, 3=审核成功
type ThirdPartyGetNickNameStatusResp struct {
	MpBaseResp
	NickName   string `json:"nickname"`    // 审核昵称
	AuditStat  int    `json:"audit_stat"`  // 审核状态（1：审核中，2：审核失败，3：审核成功）
	FailReason string `json:"fail_reason"` // 失败原因
	CreateTime int64  `json:"create_time"` // 审核提交时间
	AuditTime  int64  `json:"audit_time"`  // 审核完成时间
}

// ThirdPartyUploadAuthMaterialResp 小程序认证上传补充材料响应
type ThirdPartyUploadAuthMaterialResp struct {
	MpBaseResp
	MediaID string `json:"mediaid"` // 媒体id
}

// ThirdPartyWxaAuthContactInfo 小程序认证联系人信息
type ThirdPartyWxaAuthContactInfo struct {
	Name   string `json:"name"`   // 认证联系人姓名
	Email  string `json:"email"`  // 认证联系人邮箱
	Mobile string `json:"mobile"` // 认证联系人手机号，仅打回重填时可填写
}

// ThirdPartyWxaAuthElectronicInvoice 电子发票开票信息（invoice_type=2时必填）
type ThirdPartyWxaAuthElectronicInvoice struct {
	ID   string `json:"id"`   // 纳税识别号（15位、17、18或20位）
	Desc string `json:"desc"` // 发票备注（选填）
}

// ThirdPartyWxaAuthVatInvoice 增值税专票（数电类型）开票信息（invoice_type=4时必填）
type ThirdPartyWxaAuthVatInvoice struct {
	EnterprisePhone   string `json:"enterprise_phone"`   // 企业电话（必填）
	ID                string `json:"id"`                 // 纳税识别号（15位、17、18或20位）（必填）
	EnterpriseAddress string `json:"enterprise_address"` // 企业注册地址（必填）
	BankName          string `json:"bank_name"`          // 企业开户银行（选填）
	BankAccount       string `json:"bank_account"`       // 企业银行账号（选填）
	Desc              string `json:"desc"`               // 发票备注（选填）
}

// ThirdPartyWxaAuthInvoiceInfo 小程序认证发票信息
// invoice_type枚举: 1=不开发票, 2=电子发票, 4=增值税专票（数电类型）
type ThirdPartyWxaAuthInvoiceInfo struct {
	InvoiceType int                                 `json:"invoice_type"` // 发票类型（1：不开发票，2：电子发票，4：增值税专票（数电类型））
	Electronic  *ThirdPartyWxaAuthElectronicInvoice `json:"electronic"`   // 电子发票开票信息（invoice_type=2时必填）
	Vat         *ThirdPartyWxaAuthVatInvoice        `json:"vat"`          // 增值税专票（数电类型）开票信息（invoice_type=4时必填）
}

// ThirdPartyWxaAuthData 小程序认证请求参数
// customer_type枚举: 1=企业, 12=个体工商户, 15=个人
// account_name_type枚举: 1=基于自选词汇命名, 2=基于商标命名
// pay_type枚举: 1=消耗服务商预购包, 2=小程序开发者自行支付
// 示例: ThirdPartyWxaAuthData{CustomerType: 1, TaskID: "", AccountName: "小程序名称", AccountNameType: 1, PayType: 1, ThirdPartyPhone: "13800138000", ContactInfo: &ThirdPartyWxaAuthContactInfo{Name: "张三", Email: "zhangsan@example.com"}}
type ThirdPartyWxaAuthData struct {
	CustomerType        int                           `json:"customer_type"`        // 企业为1，个体工商户为12，个人是15
	TaskID              string                        `json:"taskid"`               // 认证任务id，打回重审调用reauth时为必填
	ContactInfo         *ThirdPartyWxaAuthContactInfo `json:"contact_info"`         // 联系人信息（必填）
	InvoiceInfo         *ThirdPartyWxaAuthInvoiceInfo `json:"invoice_info"`         // 发票信息（服务商代缴模式不需要）
	Qualification       string                        `json:"qualification"`        // 主体资质材料media_id，非个人类型必填
	QualificationOther  []string                      `json:"qualification_other"`  // 主体资质其他证明材料media_id，最多上传10张
	AccountName         string                        `json:"account_name"`         // 小程序账号名称（必填）
	AccountNameType     int                           `json:"account_name_type"`    // 小程序账号名称命名类型（1：基于自选词汇命名，2：基于商标命名）
	AccountSupplemental []string                      `json:"account_supplemental"` // 名称命中关键词-补充材料media_id，支持上传多张
	PayType             int                           `json:"pay_type"`             // 支付方式（1：消耗服务商预购包，2：小程序开发者自行支付）
	AuthIdentification  string                        `json:"auth_identification"`  // 认证类型为个人类型时可以选择要认证的身份
	AuthIdentMaterial   []string                      `json:"auth_ident_material"`  // 身份证明材料media_id，填了auth_identification则必填
	ThirdPartyPhone     string                        `json:"third_party_phone"`    // 第三方联系电话（必填）
	ServiceAppID        string                        `json:"service_appid"`        // 服务商代缴模式时必填，服务市场appid
}

// ThirdPartyWxaAuthResp 小程序认证响应
type ThirdPartyWxaAuthResp struct {
	MpBaseResp
	TaskID  string `json:"taskid"`   // 认证任务id
	AuthURL string `json:"auth_url"` // 小程序管理员授权链接
}

// ThirdPartyQueryAuthProgressData 小程序认证进度查询请求参数
// 示例: ThirdPartyQueryAuthProgressData{TaskID: "faa609b8c4524a19bc9bb6cf9edfa3b5"}
type ThirdPartyQueryAuthProgressData struct {
	TaskID string `json:"taskid"` // 认证任务id
}

// ThirdPartyQueryAuthProgressResp 小程序认证进度查询响应
// task_status枚举: 0=初始状态, 1=任务超时(24小时内有效), 2=用户授权拒绝, 3=用户授权同意,
// 4=发起人脸流程, 5=人脸认证失败, 6=人脸认证ok, 7=人脸认证后已提交手机号码下发验证码,
// 8=手机验证失败, 9=手机验证成功, 11=创建认证审核单失败, 12=创建认证审核单成功, 14=验证失败, 15=等待支付
// apply_status枚举: 0=审核单不存在, 1=待支付, 2=审核中, 3=打回重填, 4=认证通过, 5=认证最终失败(不能再修改)
type ThirdPartyQueryAuthProgressResp struct {
	MpBaseResp
	TaskStatus   int    `json:"task_status"`   // 当前任务流程的状态码
	AuthURL      string `json:"auth_url"`      // 小程序管理员授权链接
	ApplyStatus  int    `json:"apply_status"`  // 审核单状态
	OrderID      int64  `json:"orderid"`       // 小程序后台展示的认证订单号
	AppID        string `json:"appid"`         // 小程序appid
	RefillReason string `json:"refill_reason"` // 审核单被打回重填(apply_status=3)时有效
	FailReason   string `json:"fail_reason"`   // 审核最终失败的原因(apply_status=5)时有效
}

// ThirdPartyAuthIdentityLeafInfo 个人认证身份叶节点信息（职业认证材料要求）
type ThirdPartyAuthIdentityLeafInfo struct {
	Requirement string `json:"requirement"` // 认证材料要求说明
}

// ThirdPartyAuthIdentityTreeNode 个人认证身份树节点（递归结构）
type ThirdPartyAuthIdentityTreeNode struct {
	Name     string                            `json:"name"`      // 节点名称
	NodeID   int                               `json:"node_id"`   // 节点id
	NodeList []*ThirdPartyAuthIdentityTreeNode `json:"node_list"` // 子节点列表（非叶节点时有值）
	LeafInfo *ThirdPartyAuthIdentityLeafInfo   `json:"leaf_info"` // 叶节点信息（叶节点时有值）
}

// ThirdPartyAuthIdentityTreeRootInfo 个人认证身份树根节点信息
type ThirdPartyAuthIdentityTreeRootInfo struct {
	Type int `json:"type"` // 类型
}

// ThirdPartyAuthIdentityTreeResp 查询个人认证身份选项列表响应
type ThirdPartyAuthIdentityTreeResp struct {
	MpBaseResp
	IdentityTreeList []*ThirdPartyAuthIdentityTreeNode   `json:"identity_tree_list"` // 职业树列表
	RootInfo         *ThirdPartyAuthIdentityTreeRootInfo `json:"root_info"`          // 根节点信息
}

// ThirdPartySetHeadImageData 修改小程序头像请求参数
// 示例: ThirdPartySetHeadImageData{HeadImgMediaId: "xxx", X1: "0", Y1: "0", X2: "1", Y2: "1"}
type ThirdPartySetHeadImageData struct {
	HeadImgMediaId string `json:"head_img_media_id"` // 头像素材media_id
	X1             string `json:"x1"`                // 裁剪框左上角x坐标（取值范围：[0, 1]）
	Y1             string `json:"y1"`                // 裁剪框左上角y坐标（取值范围：[0, 1]）
	X2             string `json:"x2"`                // 裁剪框右下角x坐标（取值范围：[0, 1]）
	Y2             string `json:"y2"`                // 裁剪框右下角y坐标（取值范围：[0, 1]）
}

// ThirdPartySetSignatureData 设置小程序介绍请求参数
// 示例: ThirdPartySetSignatureData{Signature: "提供好玩的服务。"}
type ThirdPartySetSignatureData struct {
	Signature string `json:"signature"` // 功能介绍（简介），长度4~120字符
}

// ThirdPartyGetOrderPathInfoData 获取订单页path信息请求参数
// 示例: ThirdPartyGetOrderPathInfoData{InfoType: 0}
type ThirdPartyGetOrderPathInfoData struct {
	InfoType int `json:"info_type"` // 0:线上版，1:审核版
}

// ThirdPartyOrderPathMsg 订单页path信息
type ThirdPartyOrderPathMsg struct {
	Path        string   `json:"path"`         // 订单页path
	ImgList     []string `json:"img_list"`     // 申请提交的图片url，审核版会显示
	Video       string   `json:"video"`        // 申请提交的视频url，审核版会显示
	TestAccount string   `json:"test_account"` // 申请提交的测试账号，审核版会显示
	TestPwd     string   `json:"test_pwd"`     // 申请提交的测试密码，审核版会显示
	TestRemark  string   `json:"test_remark"`  // 申请提交的测试备注，审核版会显示
	Status      int      `json:"status"`       // 订单页path状态（2:审核中，3:审核失败，4:审核通过）
	ApplyTime   int64    `json:"apply_time"`   // 申请时间
}

// ThirdPartyGetOrderPathInfoResp 获取订单页path信息响应
type ThirdPartyGetOrderPathInfoResp struct {
	MpBaseResp
	Msg *ThirdPartyOrderPathMsg `json:"msg"` // 订单页path信息
}

// ThirdPartyApplySetOrderPathInfoBatchReq 批量申请设置订单页path信息
type ThirdPartyApplySetOrderPathInfoBatchReq struct {
	Path        string   `json:"path"`         // 申请提交的订单页path
	ImgList     []string `json:"img_list"`     // 申请提交的图片url，审核版会显示
	Video       string   `json:"video"`        // 申请提交的视频url，审核版会显示
	TestAccount string   `json:"test_account"` // 申请提交的测试账号，审核版会显示
	TestPwd     string   `json:"test_pwd"`     // 申请提交的测试密码，审核版会显示
	TestRemark  string   `json:"test_remark"`  // 申请提交的测试备注，审核版会显示
	AppidList   []string `json:"appid_list"`   // 申请提交的批量的appid，一次提交不超过100个
}

// ThirdPartyApplySetOrderPathInfoData 申请设置订单页path信息请求参数
// 示例: ThirdPartyApplySetOrderPathInfoData{BatchReq: &ThirdPartyApplySetOrderPathInfoBatchReq{Path: "pages/test", AppidList: []string{"appid1"}}}
type ThirdPartyApplySetOrderPathInfoData struct {
	BatchReq *ThirdPartyApplySetOrderPathInfoBatchReq `json:"batch_req"` // 批量申请的信息
}

// ThirdPartyCategoryInnerList 资质文件信息
type ThirdPartyCategoryInnerList struct {
	Name string `json:"name"` // 资质文件名称
	Url  string `json:"url"`  // 资质文件示例
}

// ThirdPartyCategoryExterList 资质证明列表项
type ThirdPartyCategoryExterList struct {
	InnerList []ThirdPartyCategoryInnerList `json:"inner_list"` // 资质文件列表
}

// ThirdPartyCategoryQualify 资质证明信息
type ThirdPartyCategoryQualify struct {
	ExterList []ThirdPartyCategoryExterList `json:"exter_list"` // 资质证明列表
	Remark    string                        `json:"remark"`     // 备注
}

// ThirdPartyCategoryInfo 类目信息
type ThirdPartyCategoryInfo struct {
	ID            int                        `json:"id"`             // 类目ID
	Name          string                     `json:"name"`           // 类目名称
	Level         int                        `json:"level"`          // 类目层级
	Father        int                        `json:"father"`         // 类目父级ID
	Children      []int                      `json:"children"`       // 子级类目ID列表
	SensitiveType int                        `json:"sensitive_type"` // 是否为敏感类目（1:敏感类目需资质审核，0:非敏感类目无需审核）
	Qualify       *ThirdPartyCategoryQualify `json:"qualify"`        // 资质证明信息（sensitive_type为1时需要）
}

// ThirdPartyCategoriesList 类目信息列表
type ThirdPartyCategoriesList struct {
	Categories []ThirdPartyCategoryInfo `json:"categories"` // 类目信息列表
}

// ThirdPartyGetAllCategoriesResp 获取可设置的所有类目响应
type ThirdPartyGetAllCategoriesResp struct {
	MpBaseResp
	CategoriesList *ThirdPartyCategoriesList `json:"categories_list"` // 类目信息列表
}

// ThirdPartySettingCategoryInfo 已设置的类目信息
type ThirdPartySettingCategoryInfo struct {
	First       int    `json:"first"`        // 一级类目ID
	FirstName   string `json:"first_name"`   // 一级类目名称
	Second      int    `json:"second"`       // 二级类目ID
	SecondName  string `json:"second_name"`  // 二级类目名称
	AuditStatus int    `json:"audit_status"` // 审核状态（1:审核中，2:审核不通过，3:审核通过）
	AuditReason string `json:"audit_reason"` // 审核不通过的原因
}

// ThirdPartyGetSettingCategoriesResp 获取已设置的所有类目响应
type ThirdPartyGetSettingCategoriesResp struct {
	MpBaseResp
	Categories    []ThirdPartySettingCategoryInfo `json:"categories"`     // 已设置的类目信息列表
	Limit         int                             `json:"limit"`          // 一个更改周期内可以添加类目的次数
	Quota         int                             `json:"quota"`          // 本更改周期内还可以添加类目的次数
	CategoryLimit int                             `json:"category_limit"` // 最多可以设置的类目数量
}

// ThirdPartyGetAllCategoriesByTypeData 获取不同类型主体可设置的类目请求参数
// 示例: ThirdPartyGetAllCategoriesByTypeData{VerifyType: 1}
type ThirdPartyGetAllCategoriesByTypeData struct {
	VerifyType int `json:"verify_type"` // 主体类型（0:个人，1:企业，2:政府，3:媒体，4:其他组织）
}

// ThirdPartyAddCategoryCertificate 类目资质信息
type ThirdPartyAddCategoryCertificate struct {
	Key   string `json:"key"`   // 资质名称
	Value string `json:"value"` // 资质图片media_id（通过新增临时素材接口获取）
}

// ThirdPartyAddCategoryItem 添加类目信息项
type ThirdPartyAddCategoryItem struct {
	First      int                                `json:"first"`      // 一级类目ID
	Second     int                                `json:"second"`     // 二级类目ID
	Certicates []ThirdPartyAddCategoryCertificate `json:"certicates"` // 资质信息列表（敏感类目必填）
}

// ThirdPartyAddCategoryData 添加类目请求参数
// 示例: ThirdPartyAddCategoryData{Categories: []ThirdPartyAddCategoryItem{{First: 8, Second: 39}}}
type ThirdPartyAddCategoryData struct {
	Categories []ThirdPartyAddCategoryItem `json:"categories"` // 类目信息列表
}

// ThirdPartyDeleteCategoryData 删除类目请求参数
// 示例: ThirdPartyDeleteCategoryData{First: 1, Second: 10}
type ThirdPartyDeleteCategoryData struct {
	First  int `json:"first"`  // 一级类目ID
	Second int `json:"second"` // 二级类目ID
}

// ThirdPartyCategoryNameItem 类目名称信息
type ThirdPartyCategoryNameItem struct {
	FirstClass  string `json:"first_class"`  // 一级类目名称
	SecondClass string `json:"second_class"` // 二级类目名称
	ThirdClass  string `json:"third_class"`  // 三级类目名称（可选）
	FirstID     int    `json:"first_id"`     // 一级类目ID
	SecondID    int    `json:"second_id"`    // 二级类目ID
	ThirdID     int    `json:"third_id"`     // 三级类目ID（可选）
}

// ThirdPartyGetAllCategoryNameResp 获取类目名称信息响应
type ThirdPartyGetAllCategoryNameResp struct {
	MpBaseResp
	CategoryList []ThirdPartyCategoryNameItem `json:"category_list"` // 类目信息列表
}

// ThirdPartyModifyCategoryData 修改类目资质信息请求参数
// 示例: ThirdPartyModifyCategoryData{First: 8, Second: 39, Certicates: []ThirdPartyAddCategoryCertificate{{Key: "资质名称", Value: "media_id"}}}
type ThirdPartyModifyCategoryData struct {
	First      int                                `json:"first"`      // 一级类目ID
	Second     int                                `json:"second"`     // 二级类目ID
	Certicates []ThirdPartyAddCategoryCertificate `json:"certicates"` // 资质信息列表
}

// ThirdPartyGetPrivacySettingData 获取小程序用户隐私保护指引请求参数
// 示例: ThirdPartyGetPrivacySettingData{PrivacyVer: 2}
type ThirdPartyGetPrivacySettingData struct {
	PrivacyVer int `json:"privacy_ver"` // 版本（1:现网版本，2:开发版本，默认2）
}

// ThirdPartyPrivacySettingItem 用户信息配置项
type ThirdPartyPrivacySettingItem struct {
	PrivacyKey   string `json:"privacy_key"`   // 用户信息类型
	PrivacyText  string `json:"privacy_text"`  // 收集用途
	PrivacyLabel string `json:"privacy_label"` // 标签
}

// ThirdPartyPrivacyOwnerSetting 收集方（开发者）信息配置
type ThirdPartyPrivacyOwnerSetting struct {
	ContactPhone         string `json:"contact_phone"`          // 手机号
	ContactEmail         string `json:"contact_email"`          // 邮箱
	ContactQQ            string `json:"contact_qq"`             // QQ号
	ContactWeixin        string `json:"contact_weixin"`         // 微信号
	StoreExpireTimestamp string `json:"store_expire_timestamp"` // 存储期限（如"30天"）
	ExtFileMediaId       string `json:"ext_file_media_id"`      // 自定义隐私指引media_id
	NoticeMethod         string `json:"notice_method"`          // 通知方式
	StoreRegion          int    `json:"store_region"`           // 存储地区
}

// ThirdPartyPrivacyDescItem 用户信息类型描述
type ThirdPartyPrivacyDescItem struct {
	PrivacyKey  string `json:"privacy_key"`  // 用户信息类型
	PrivacyDesc string `json:"privacy_desc"` // 描述
}

// ThirdPartyPrivacyDesc 用户信息类型描述列表
type ThirdPartyPrivacyDesc struct {
	PrivacyDescList []ThirdPartyPrivacyDescItem `json:"privacy_desc_list"` // 描述列表
}

// ThirdPartySdkPrivacyItem SDK收集的信息
type ThirdPartySdkPrivacyItem struct {
	PrivacyKey   string `json:"privacy_key"`   // 用户信息类型
	PrivacyText  string `json:"privacy_text"`  // 收集用途
	PrivacyLabel string `json:"privacy_label"` // 标签
}

// ThirdPartySdkPrivacyInfo SDK隐私信息
type ThirdPartySdkPrivacyInfo struct {
	SdkName    string                     `json:"sdk_name"`     // SDK名称
	SdkBizName string                     `json:"sdk_biz_name"` // SDK提供方主体名称
	SdkList    []ThirdPartySdkPrivacyItem `json:"sdk_list"`     // SDK收集的信息列表
}

// ThirdPartyGetPrivacySettingResp 获取小程序用户隐私保护指引响应
type ThirdPartyGetPrivacySettingResp struct {
	MpBaseResp
	CodeExist          int                            `json:"code_exist"`            // 代码是否存在（0:不存在，1:存在）
	PrivacyList        []string                       `json:"privacy_list"`          // 代码检测出的用户信息类型
	SettingList        []ThirdPartyPrivacySettingItem `json:"setting_list"`          // 要收集的用户信息配置
	UpdateTime         int64                          `json:"update_time"`           // 更新时间
	OwnerSetting       *ThirdPartyPrivacyOwnerSetting `json:"owner_setting"`         // 收集方信息配置
	PrivacyDesc        *ThirdPartyPrivacyDesc         `json:"privacy_desc"`          // 用户信息类型描述
	SdkPrivacyInfoList []ThirdPartySdkPrivacyInfo     `json:"sdk_privacy_info_list"` // 第三方SDK信息
}

// ThirdPartyUploadPrivacySettingReq 上传自定义小程序用户隐私保护指引请求
type ThirdPartyUploadPrivacySettingReq struct {
	File MediaFieldItem `form:"file" field:"file"` // 只支持传txt文件
}

// ThirdPartyUploadPrivacySettingResp 上传自定义小程序用户隐私保护指引响应
type ThirdPartyUploadPrivacySettingResp struct {
	MpBaseResp
	ExtFileMediaId string `json:"ext_file_media_id"` // 文件的media_id
}

// ThirdPartySetPrivacySettingData 设置小程序用户隐私保护指引请求参数
// 示例: ThirdPartySetPrivacySettingData{PrivacyVer: 2, OwnerSetting: &ThirdPartyPrivacyOwnerSetting{NoticeMethod: "弹窗"}, SettingList: []ThirdPartyPrivacySettingItem{{PrivacyKey: "UserInfo", PrivacyText: "展示用户信息"}}}
type ThirdPartySetPrivacySettingData struct {
	PrivacyVer         int                            `json:"privacy_ver"`           // 版本（1:现网版本，2:开发版本，默认2）
	SettingList        []ThirdPartyPrivacySettingItem `json:"setting_list"`          // 要收集的用户信息配置（privacy_ver=2时必填）
	OwnerSetting       *ThirdPartyPrivacyOwnerSetting `json:"owner_setting"`         // 收集方（开发者）信息配置（必填）
	SdkPrivacyInfoList []ThirdPartySdkPrivacyInfo     `json:"sdk_privacy_info_list"` // 第三方SDK信息
}

// ThirdPartyServerDomain 服务器域名配置
type ThirdPartyServerDomain struct {
	RequestDomain   []string `json:"requestdomain"`   // request合法域名
	WsRequestDomain []string `json:"wsrequestdomain"` // socket合法域名
	UploadDomain    []string `json:"uploaddomain"`    // uploadFile合法域名
	DownloadDomain  []string `json:"downloaddomain"`  // downloadFile合法域名
	UdpDomain       []string `json:"udpdomain"`       // udp合法域名
	TcpDomain       []string `json:"tcpdomain"`       // tcp合法域名
}

// ThirdPartyGetEffectiveServerDomainResp 获取发布后生效服务器域名列表响应
type ThirdPartyGetEffectiveServerDomainResp struct {
	MpBaseResp
	MpDomain        *ThirdPartyServerDomain `json:"mp_domain"`        // 公众平台配置的服务器域名列表
	ThirdDomain     *ThirdPartyServerDomain `json:"third_domain"`     // 第三方平台接口配置的服务器域名
	DirectDomain    *ThirdPartyServerDomain `json:"direct_domain"`    // 通过modify_domain_directly接口配置的服务器域名列表
	EffectiveDomain *ThirdPartyServerDomain `json:"effective_domain"` // 最后生效的域名列表
}

// ThirdPartyGetEffectiveJumpDomainResp 获取发布后生效业务域名列表响应
type ThirdPartyGetEffectiveJumpDomainResp struct {
	MpBaseResp
	MpWebviewDomain        []string `json:"mp_webviewdomain"`        // 公众平台配置的业务域名列表
	ThirdWebviewDomain     []string `json:"third_webviewdomain"`     // 第三方平台接口配置的业务域名
	DirectWebviewDomain    []string `json:"direct_webviewdomain"`    // 通过modifyJumpDomainDirectly接口配置的业务域名列表
	EffectiveWebviewDomain []string `json:"effective_webviewdomain"` // 最后生效的业务域名列表
}

// ThirdPartyPrefetchDnsDomainItem DNS预解析域名项
type ThirdPartyPrefetchDnsDomainItem struct {
	URL    string `json:"url"`              // 域名URL
	Status int    `json:"status,omitempty"` // 状态（0:正常）
}

// ThirdPartyGetPrefetchDomainResp 获取DNS预解析域名响应
type ThirdPartyGetPrefetchDomainResp struct {
	MpBaseResp
	PrefetchDnsDomain []ThirdPartyPrefetchDnsDomainItem `json:"prefetch_dns_domain"` // 预解析DNS域名列表
	SizeLimit         int                               `json:"size_limit"`          // 总共可配置域名个数
}

// ThirdPartyGetJumpDomainConfirmFileResp 获取业务域名校验文件响应
type ThirdPartyGetJumpDomainConfirmFileResp struct {
	MpBaseResp
	FileName    string `json:"file_name"`    // 文件名
	FileContent string `json:"file_content"` // 文件内容
}

// ThirdPartyModifyServerDomainData 配置小程序服务器域名请求参数
// action可选值: add(添加), delete(删除), set(覆盖), get(获取)
// 示例: ThirdPartyModifyServerDomainData{Action: "add", RequestDomain: []string{"https://www.example.com"}}
type ThirdPartyModifyServerDomainData struct {
	Action          string   `json:"action"`          // 操作类型
	RequestDomain   []string `json:"requestdomain"`   // request合法域名（action=get时不需要）
	WsRequestDomain []string `json:"wsrequestdomain"` // socket合法域名（action=get时不需要）
	UploadDomain    []string `json:"uploaddomain"`    // uploadFile合法域名（action=get时不需要）
	DownloadDomain  []string `json:"downloaddomain"`  // downloadFile合法域名（action=get时不需要）
	UdpDomain       []string `json:"udpdomain"`       // udp合法域名（action=get时不需要）
	TcpDomain       []string `json:"tcpdomain"`       // tcp合法域名（action=get时不需要）
}

// ThirdPartyModifyServerDomainResp 配置小程序服务器域名响应
type ThirdPartyModifyServerDomainResp struct {
	MpBaseResp
	RequestDomain          []string `json:"requestdomain"`           // request合法域名
	WsRequestDomain        []string `json:"wsrequestdomain"`         // socket合法域名
	UploadDomain           []string `json:"uploaddomain"`            // uploadFile合法域名
	DownloadDomain         []string `json:"downloaddomain"`          // downloadFile合法域名
	UdpDomain              []string `json:"udpdomain"`               // udp合法域名
	TcpDomain              []string `json:"tcpdomain"`               // tcp合法域名
	InvalidRequestDomain   []string `json:"invalid_requestdomain"`   // request不合法域名
	InvalidWsRequestDomain []string `json:"invalid_wsrequestdomain"` // socket不合法域名
	InvalidUploadDomain    []string `json:"invalid_uploaddomain"`    // uploadFile不合法域名
	InvalidDownloadDomain  []string `json:"invalid_downloaddomain"`  // downloadFile不合法域名
	InvalidUdpDomain       []string `json:"invalid_udpdomain"`       // udp不合法域名
	InvalidTcpDomain       []string `json:"invalid_tcpdomain"`       // tcp不合法域名
	NoIcpDomain            []string `json:"no_icp_domain"`           // 没有经过ICP备案的域名
}

// ThirdPartyModifyWebviewDomainData 配置小程序业务域名请求参数
// action可选值: add(添加), delete(删除), set(覆盖), get(获取)
// 示例: ThirdPartyModifyWebviewDomainData{Action: "add", WebviewDomain: []string{"https://www.example.com"}}
type ThirdPartyModifyWebviewDomainData struct {
	Action        string   `json:"action"`        // 操作类型（不传则默认将第三方平台登记的业务域名全部添加）
	WebviewDomain []string `json:"webviewdomain"` // 小程序业务域名（action=get时不需要）
}

// ThirdPartyModifyJumpDomainDirectlyResp 快速配置小程序业务域名响应
type ThirdPartyModifyJumpDomainDirectlyResp struct {
	MpBaseResp
	WebviewDomain []string `json:"webviewdomain"` // 业务域名
}

// ThirdPartySetPrefetchDomainData 设置DNS预解析域名请求参数
// 示例: ThirdPartySetPrefetchDomainData{PrefetchDnsDomain: []ThirdPartyPrefetchDnsDomainItem{{URL: "d1.com"}, {URL: "d2.com"}}}
type ThirdPartySetPrefetchDomainData struct {
	PrefetchDnsDomain []ThirdPartyPrefetchDnsDomainItem `json:"prefetch_dns_domain"` // 预解析DNS域名列表
}

// ThirdPartyIcpAuditDataItem 备案驳回原因项
type ThirdPartyIcpAuditDataItem struct {
	KeyName string `json:"key_name"` // 审核不通过的字段中文名
	Error   string `json:"error"`    // 字段不通过的原因
	Suggest string `json:"suggest"`  // 修改建议
}

// ThirdPartyIcpEntranceInfo 备案状态信息
type ThirdPartyIcpEntranceInfo struct {
	Status          int                          `json:"status"`            // 备案状态（2:平台审核中，3:平台审核驳回，4:管局审核中，5:管局审核驳回，6:已备案，1024-1031:未备案相关状态）
	IsCanceling     bool                         `json:"is_canceling"`      // 是否正在注销备案
	AuditData       []ThirdPartyIcpAuditDataItem `json:"audit_data"`        // 驳回原因（备案不通过时返回）
	Available       int                          `json:"available"`         // 备案入口是否开放（0:不开放，1:开放）
	SmsVerifyStatus int                          `json:"sms_verify_status"` // 管局短信核验状态（仅status=4时有效，1:等待核验中，2:核验完成，3:核验超时）
}

// ThirdPartyGetIcpEntranceInfoResp 获取小程序备案状态及驳回原因响应
type ThirdPartyGetIcpEntranceInfoResp struct {
	MpBaseResp
	Info *ThirdPartyIcpEntranceInfo `json:"info"` // 备案状态信息
}

// ThirdPartyQueryIcpVerifyTaskData 查询人脸核身任务状态请求参数
// 示例: ThirdPartyQueryIcpVerifyTaskData{TaskID: "R5PqRPNb6GmG3i0rqd4pTg"}
type ThirdPartyQueryIcpVerifyTaskData struct {
	TaskID string `json:"task_id"` // 人脸核身任务id
}

// ThirdPartyQueryIcpVerifyTaskResp 查询人脸核身任务状态响应
type ThirdPartyQueryIcpVerifyTaskResp struct {
	MpBaseResp
	IsFinish            bool `json:"is_finish"`              // 人脸核身任务是否已完成
	FaceStatus          int  `json:"face_status"`            // 任务状态（0:未开始，1:等待中，2:失败，3:成功）
	AlongWithAuthResult int  `json:"along_with_auth_result"` // 发起时along_with_auth填true时有效（9:认证短信核验通过）
}

// ThirdPartyQueryAuthAndIcpData 查询小程序认证及备案进度请求参数
// 示例: ThirdPartyQueryAuthAndIcpData{ProcedureID: "2df5025489464f2288e93395b75a628c"}
type ThirdPartyQueryAuthAndIcpData struct {
	ProcedureID string `json:"procedure_id"` // 小程序认证及备案任务流程id
}

// ThirdPartyQueryAuthAndIcpHintsItem 错误提示项（创建备案审核单失败时返回）
type ThirdPartyQueryAuthAndIcpHintsItem struct {
	ErrCode  int    `json:"errcode"`   // 字段校验的错误码
	ErrField string `json:"err_field"` // 校验失败的字段
	ErrMsg   string `json:"errmsg"`    // 校验失败提示信息
}

// ThirdPartyQueryAuthAndIcpIcpAudit 小程序备案相关信息
type ThirdPartyQueryAuthAndIcpIcpAudit struct {
	Hints           []ThirdPartyQueryAuthAndIcpHintsItem `json:"hints"`             // 错误提示（procedure_status=21时返回）
	AuditData       []ThirdPartyIcpAuditDataItem         `json:"audit_data"`        // 驳回原因（procedure_status=23、25时返回）
	SmsVerifyStatus int                                  `json:"sms_verify_status"` // 管局短信核验状态（procedure_status=24时有效，1:等待核验中，2:核验完成，3:核验超时）
}

// ThirdPartyQueryAuthAndIcpResp 查询小程序认证及备案进度响应
// procedure_status枚举: 9=手机验证成功, 15=等待支付认证审核费用, 16=认证审核费用支付成功, 17=认证审核中,
// 18=认证审核驳回, 19=认证审核通过, 20=认证审核最终失败, 21=创建备案审核单失败, 22=备案平台审核中,
// 23=备案平台审核驳回, 24=备案管局审核中, 25=管局审核驳回, 26=认证及备案完成, 27=流程已过期,
// 28=流程已终止, 29=备案已撤回
type ThirdPartyQueryAuthAndIcpResp struct {
	MpBaseResp
	ProcedureStatus int                                `json:"procedure_status"` // 当前任务流程状态
	OrderID         int                                `json:"orderid"`          // 小程序后台展示的认证订单号
	RefillReason    string                             `json:"refill_reason"`    // 认证审核单被驳回原因（procedure_status=18时有效）
	FailReason      string                             `json:"fail_reason"`      // 认证审核最终失败原因（procedure_status=20时有效）
	IcpAudit        *ThirdPartyQueryAuthAndIcpIcpAudit `json:"icp_audit"`        // 小程序备案相关信息
}

// ThirdPartyCreateIcpVerifyTaskData 发起小程序管理员人脸核身请求参数
// 示例: ThirdPartyCreateIcpVerifyTaskData{AlongWithAuth: true}
type ThirdPartyCreateIcpVerifyTaskData struct {
	AlongWithAuth bool `json:"along_with_auth"` // 小程序认证及备案二合一场景（true），否则为小程序备案场景（false），默认false
}

// ThirdPartyCreateIcpVerifyTaskResp 发起小程序管理员人脸核身响应
type ThirdPartyCreateIcpVerifyTaskResp struct {
	MpBaseResp
	TaskID    string `json:"task_id"`    // 人脸核验任务id
	VerifyURL string `json:"verify_url"` // 人脸核验任务url（along_with_auth=true时返回）
}

// ThirdPartySubmitAuthAndIcpResp 申请小程序认证及备案响应
type ThirdPartySubmitAuthAndIcpResp struct {
	MpBaseResp
	Hints       []ThirdPartyQueryAuthAndIcpHintsItem `json:"hints"`        // 错误提示
	ProcedureID string                               `json:"procedure_id"` // 小程序认证及备案任务流程id
	PayURL      string                               `json:"pay_url"`      // 付费链接（pay_type=2时返回）
}

// ThirdPartySubmitAuthAndIcpData 申请小程序认证及备案请求参数
type ThirdPartySubmitAuthAndIcpData struct {
	AuthData     *ThirdPartyAuthData     `json:"auth_data"`     // 认证数据
	IcpSubject   *ThirdPartyIcpSubject   `json:"icp_subject"`   // 备案主体信息
	IcpApplets   *ThirdPartyIcpApplets   `json:"icp_applets"`   // 微信小程序信息
	IcpMaterials *ThirdPartyIcpMaterials `json:"icp_materials"` // 其他备案媒体材料
}

// ThirdPartyAuthData 认证数据
type ThirdPartyAuthData struct {
	CustomerType        int                        `json:"customer_type"`        // 主体类型（1:企业，12:个体工商户，15:个人）
	TaskID              string                     `json:"taskid"`               // 认证任务id（打回重审时必填）
	ContactInfo         *ThirdPartyAuthContactInfo `json:"contact_info"`         // 联系人信息
	InvoiceInfo         *ThirdPartyAuthInvoiceInfo `json:"invoice_info"`         // 发票信息
	Qualification       string                     `json:"qualification"`        // 主体资质材料media_id（非个人类型必填）
	QualificationOther  []string                   `json:"qualification_other"`  // 主体资质其他证明材料media_id（最多10张）
	AccountName         string                     `json:"account_name"`         // 小程序账号名称
	AccountNameType     int                        `json:"account_name_type"`    // 名称命名类型（1:自选词汇，2:商标）
	AccountSupplemental []string                   `json:"account_supplemental"` // 名称补充材料media_id
	PayType             int                        `json:"pay_type"`             // 支付方式（1:服务商代缴，2:开发者自行支付）
	AuthIdentification  string                     `json:"auth_identification"`  // 个人认证身份选项名称
	AuthIdentMaterial   []string                   `json:"auth_ident_material"`  // 身份证明材料media_id
	ThirdPartyPhone     string                     `json:"third_party_phone"`    // 第三方联系电话
	ServiceAppid        string                     `json:"service_appid"`        // 服务市场appid（服务商代缴模式必填）
}

// ThirdPartyAuthContactInfo 联系人信息
type ThirdPartyAuthContactInfo struct {
	Name   string `json:"name"`   // 认证联系人姓名
	Email  string `json:"email"`  // 认证联系人邮箱
	Mobile string `json:"mobile"` // 认证联系人手机号（仅打回重填时可填写）
}

// ThirdPartyAuthInvoiceInfo 发票信息
type ThirdPartyAuthInvoiceInfo struct {
	InvoiceType int                              `json:"invoice_type"` // 发票类型（1:不开发票，2:电子发票，4:增值税专票数电类型）
	Electronic  *ThirdPartyAuthElectronicInvoice `json:"electronic"`   // 电子发票信息（invoice_type=2时必填）
	Vat         *ThirdPartyAuthVatInvoice        `json:"vat"`          // 增值税专票信息（invoice_type=4时必填）
}

// ThirdPartyAuthElectronicInvoice 电子发票开票信息
type ThirdPartyAuthElectronicInvoice struct {
	ID   string `json:"id"`   // 纳税识别号
	Desc string `json:"desc"` // 发票备注
}

// ThirdPartyAuthVatInvoice 增值税专票（数电类型）开票信息
type ThirdPartyAuthVatInvoice struct {
	EnterprisePhone   string `json:"enterprise_phone"`   // 企业电话
	ID                string `json:"id"`                 // 纳税识别号
	EnterpriseAddress string `json:"enterprise_address"` // 企业注册地址
	BankName          string `json:"bank_name"`          // 企业开户银行
	BankAccount       string `json:"bank_account"`       // 企业银行账号
	Desc              string `json:"desc"`               // 发票备注
}

// ThirdPartyIcpSubject 备案主体信息
type ThirdPartyIcpSubject struct {
	BaseInfo        *ThirdPartyIcpSubjectBaseInfo        `json:"base_info"`         // 主体基本信息
	PersonalInfo    *ThirdPartyIcpSubjectPersonalInfo    `json:"personal_info"`     // 个人主体额外信息
	OrganizeInfo    *ThirdPartyIcpSubjectOrganizeInfo    `json:"organize_info"`     // 主体额外信息
	PrincipalInfo   *ThirdPartyIcpSubjectPrincipalInfo   `json:"principal_info"`    // 主体负责人信息
	LegalPersonInfo *ThirdPartyIcpSubjectLegalPersonInfo `json:"legal_person_info"` // 法人信息
}

// ThirdPartyIcpSubjectBaseInfo 主体基本信息
type ThirdPartyIcpSubjectBaseInfo struct {
	Type         int    `json:"type"`          // 主体性质（仅支持企业、个体工商户、个人）
	Name         string `json:"name"`          // 主办单位名称
	Province     string `json:"province"`      // 备案省份代码
	City         string `json:"city"`          // 备案城市代码
	District     string `json:"district"`      // 备案县区代码
	Address      string `json:"address"`       // 通讯地址
	Comment      string `json:"comment"`       // 主体信息备注
	RecordNumber string `json:"record_number"` // 主体备案号
}

// ThirdPartyIcpSubjectPersonalInfo 个人主体额外信息
type ThirdPartyIcpSubjectPersonalInfo struct {
	ResidencePermit string `json:"residence_permit"` // 临时居住证明照片media_id（个人备案且非本省人员需提供）
}

// ThirdPartyIcpSubjectOrganizeInfo 主体额外信息
type ThirdPartyIcpSubjectOrganizeInfo struct {
	CertificateType    int    `json:"certificate_type"`    // 主体证件类型
	CertificateNumber  string `json:"certificate_number"`  // 主体证件号码
	CertificateAddress string `json:"certificate_address"` // 主体证件住所
	CertificatePhoto   string `json:"certificate_photo"`   // 主体证件照片media_id（非个人类型必填）
}

// ThirdPartyIcpSubjectPrincipalInfo 主体负责人信息
type ThirdPartyIcpSubjectPrincipalInfo struct {
	Name                         string `json:"name"`                            // 负责人姓名
	Mobile                       string `json:"mobile"`                          // 负责人联系方式
	Email                        string `json:"email"`                           // 负责人电子邮件
	EmergencyContact             string `json:"emergency_contact"`               // 负责人应急联系方式
	CertificateType              int    `json:"certificate_type"`                // 负责人证件类型
	CertificateNumber            string `json:"certificate_number"`              // 负责人证件号码
	CertificateValidityDateStart string `json:"certificate_validity_date_start"` // 证件有效期起始日期(YYYYmmdd)
	CertificateValidityDateEnd   string `json:"certificate_validity_date_end"`   // 证件有效期终止日期(YYYYmmdd或"长期")
	CertificatePhotoFront        string `json:"certificate_photo_front"`         // 负责人证件正面照片media_id
	CertificatePhotoBack         string `json:"certificate_photo_back"`          // 负责人证件背面照片media_id
	AuthorizationLetter          string `json:"authorization_letter"`            // 授权书media_id（主体负责人不是法人时需要）
	VerifyTaskID                 string `json:"verify_task_id"`                  // 扫脸认证任务id
}

// ThirdPartyIcpSubjectLegalPersonInfo 法人信息
type ThirdPartyIcpSubjectLegalPersonInfo struct {
	Name              string `json:"name"`               // 法人代表姓名
	CertificateNumber string `json:"certificate_number"` // 法人证件号码
}

// ThirdPartyIcpApplets 微信小程序信息
type ThirdPartyIcpApplets struct {
	BaseInfo      *ThirdPartyIcpAppletsBaseInfo      `json:"base_info"`      // 微信小程序基本信息
	PrincipalInfo *ThirdPartyIcpAppletsPrincipalInfo `json:"principal_info"` // 小程序负责人信息
}

// ThirdPartyIcpAppletsBaseInfo 微信小程序基本信息
type ThirdPartyIcpAppletsBaseInfo struct {
	Appid               string                    `json:"appid"`                 // 小程序ID（不用填写，后台自动拉取）
	Name                string                    `json:"name"`                  // 小程序名称（不用填写，后台自动拉取）
	ServiceContentTypes []int                     `json:"service_content_types"` // 小程序服务内容类型（最多5个二级类型）
	NrlxDetails         []ThirdPartyIcpNrlxDetail `json:"nrlx_details"`          // 前置审批项
	Comment             string                    `json:"comment"`               // 小程序经营内容描述（20-200字）
	RecordNumber        string                    `json:"record_number"`         // 小程序备案号
}

// ThirdPartyIcpNrlxDetail 前置审批项
type ThirdPartyIcpNrlxDetail struct {
	Type  int    `json:"type"`  // 前置审批类型
	Code  string `json:"code"`  // 前置审批号（非"以上都不涉及"时必填）
	Media string `json:"media"` // 前置审批媒体材料media_id（非"以上都不涉及"时必填）
}

// ThirdPartyIcpAppletsPrincipalInfo 小程序负责人信息
type ThirdPartyIcpAppletsPrincipalInfo struct {
	Name                         string `json:"name"`                            // 负责人姓名
	Mobile                       string `json:"mobile"`                          // 负责人联系方式
	Email                        string `json:"email"`                           // 负责人电子邮件
	EmergencyContact             string `json:"emergency_contact"`               // 负责人应急联系方式
	CertificateType              int    `json:"certificate_type"`                // 负责人证件类型
	CertificateNumber            string `json:"certificate_number"`              // 负责人证件号码
	CertificateValidityDateStart string `json:"certificate_validity_date_start"` // 证件有效期起始日期(YYYYmmdd)
	CertificateValidityDateEnd   string `json:"certificate_validity_date_end"`   // 证件有效期终止日期(YYYYmmdd或"长期")
	CertificatePhotoFront        string `json:"certificate_photo_front"`         // 负责人证件正面照片media_id
	CertificatePhotoBack         string `json:"certificate_photo_back"`          // 负责人证件背面照片media_id
	AuthorizationLetter          string `json:"authorization_letter"`            // 授权书media_id（小程序负责人不是法人时需要）
	VerifyTaskID                 string `json:"verify_task_id"`                  // 扫脸认证任务id（小程序负责人需要扫脸）
}

// ThirdPartyIcpMaterials 其他备案媒体材料
type ThirdPartyIcpMaterials struct {
	CommitmentLetter                 []string `json:"commitment_letter"`                  // 互联网信息服务承诺书media_id（最多1个）
	BusinessNameChangeLetter         []string `json:"business_name_change_letter"`        // 主体更名函media_id（非个人且更名时需上传，最多1个）
	PartyBuildingConfirmationLetter  []string `json:"party_building_confirmation_letter"` // 党建确认函media_id（最多1个）
	PromiseVideo                     []string `json:"promise_video"`                      // 承诺视频media_id（最多1个）
	AuthenticityResponsibilityLetter []string `json:"authenticity_responsibility_letter"` // 网站备案信息真实性责任告知书media_id（最多1个）
	AuthenticityCommitmentLetter     []string `json:"authenticity_commitment_letter"`     // 小程序备案信息真实性承诺书media_id（最多1个）
	WebsiteConstructionProposal      []string `json:"website_construction_proposal"`      // 小程序建设方案书media_id（最多1个）
	SubjectOtherMaterials            []string `json:"subject_other_materials"`            // 主体其它附件media_id（最多10个）
	AppletsOtherMaterials            []string `json:"applets_other_materials"`            // 小程序其它附件media_id（最多10个）
	HoldingCertificatePhoto          []string `json:"holding_certificate_photo"`          // 手持证件照media_id（最多1个）
}

// ThirdPartyUploadIcpMediaReq 上传小程序备案媒体材料请求
type ThirdPartyUploadIcpMediaReq struct {
	Type            string         `form:"type"`
	CertificateType int            `form:"certificate_type,omitempty"`
	IcpOrderField   string         `form:"icp_order_field"`
	Media           MediaFieldItem `form:"media" field:"file"`
}

type ThirdPartyUploadIcpMediaResp struct {
	MpBaseResp
	Type      string `json:"type"`
	MediaId   string `json:"media_id"`
	CreatedAt int64  `json:"created_at"`
}

// ThirdPartyApplyIcpFilingData 申请小程序备案请求参数（复用已有的主体信息、小程序信息和材料结构体）
type ThirdPartyApplyIcpFilingData struct {
	IcpSubject   *ThirdPartyIcpSubject   `json:"icp_subject"`   // 备案主体信息
	IcpApplets   *ThirdPartyIcpApplets   `json:"icp_applets"`   // 微信小程序信息
	IcpMaterials *ThirdPartyIcpMaterials `json:"icp_materials"` // 其他备案媒体材料
}

// ThirdPartyApplyIcpFilingResp 申请小程序备案响应
type ThirdPartyApplyIcpFilingResp struct {
	MpBaseResp
	Hints []ThirdPartyQueryAuthAndIcpHintsItem `json:"hints"` // 错误提示
}

// ThirdPartyCancelIcpFilingData 注销小程序备案请求参数
// cancel_type枚举: 1=注销主体, 2=注销小程序, 3=注销微信小程序
// reason_type枚举: 1=不再运营该小程序, 2=主体信息发生变更需注销备案后重新备案
// 示例: ThirdPartyCancelIcpFilingData{CancelType: 1}
type ThirdPartyCancelIcpFilingData struct {
	CancelType int `json:"cancel_type"` // 注销类型（1:注销主体，2:注销小程序，3:注销微信小程序）
	ReasonType int `json:"reason_type"` // 注销原因（1:不再运营，2:主体信息变更需重新备案）
}

// ThirdPartyGetOnlineIcpOrderResp 获取小程序已备案详情响应（不包括图片、视频材料，数据已脱敏）
type ThirdPartyGetOnlineIcpOrderResp struct {
	MpBaseResp
	IcpSubject *ThirdPartyIcpSubject `json:"icp_subject"` // 备案主体信息
	IcpApplets *ThirdPartyIcpApplets `json:"icp_applets"` // 微信小程序信息
}

// ThirdPartyQueryIcpServiceContentTypesItem 服务内容类型项
type ThirdPartyQueryIcpServiceContentTypesItem struct {
	Type       int    `json:"type"`        // 服务内容类型id
	ParentType int    `json:"parent_type"` // 父类型id（0表示一级类型，非0表示二级类型）
	Name       string `json:"name"`        // 名称
	Remark     string `json:"remark"`      // 备注
}

// ThirdPartyQueryIcpServiceContentTypesResp 获取小程序服务内容类型响应
type ThirdPartyQueryIcpServiceContentTypesResp struct {
	MpBaseResp
	Items []ThirdPartyQueryIcpServiceContentTypesItem `json:"items"` // 服务内容类型列表
}

// ThirdPartyQueryIcpCertificateTypesItem 证件类型项
type ThirdPartyQueryIcpCertificateTypesItem struct {
	Type        int    `json:"type"`         // 证件类型id
	SubjectType int    `json:"subject_type"` // 单位性质id（该证件类型对应的单位性质）
	Name        string `json:"name"`         // 证件名称
	Remark      string `json:"remark"`       // 备注
}

// ThirdPartyQueryIcpCertificateTypesResp 获取证件类型响应
type ThirdPartyQueryIcpCertificateTypesResp struct {
	MpBaseResp
	Items []ThirdPartyQueryIcpCertificateTypesItem `json:"items"` // 证件类型列表
}

// ThirdPartyQueryIcpDistrictCodeItem 区域信息项（区级别，无子级）
type ThirdPartyQueryIcpDistrictCodeItem struct {
	Type int    `json:"type"` // 区域类型（1:省份，2:市，3:区）
	Code int    `json:"code"` // 区域代码
	Name string `json:"name"` // 区域名称
}

// ThirdPartyQueryIcpDistrictCodeCity 区域信息项（市级别，包含区子级）
type ThirdPartyQueryIcpDistrictCodeCity struct {
	Type    int                                  `json:"type"`     // 区域类型（1:省份，2:市，3:区）
	Code    int                                  `json:"code"`     // 区域代码
	Name    string                               `json:"name"`     // 区域名称
	SubList []ThirdPartyQueryIcpDistrictCodeItem `json:"sub_list"` // 下级区域信息列表
}

// ThirdPartyQueryIcpDistrictCodeProvince 区域信息项（省级别，包含市子级）
type ThirdPartyQueryIcpDistrictCodeProvince struct {
	Type    int                                  `json:"type"`     // 区域类型（1:省份，2:市，3:区）
	Code    int                                  `json:"code"`     // 区域代码
	Name    string                               `json:"name"`     // 区域名称
	SubList []ThirdPartyQueryIcpDistrictCodeCity `json:"sub_list"` // 下级区域信息列表
}

// ThirdPartyQueryIcpDistrictCodeResp 获取区域信息响应
type ThirdPartyQueryIcpDistrictCodeResp struct {
	MpBaseResp
	Items []ThirdPartyQueryIcpDistrictCodeProvince `json:"items"` // 区域信息列表（省级）
}

// ThirdPartyQueryIcpSubjectTypesItem 单位性质项
type ThirdPartyQueryIcpSubjectTypesItem struct {
	Type   int    `json:"type"`   // 单位性质类型id
	Name   string `json:"name"`   // 名称
	Remark string `json:"remark"` // 备注
}

// ThirdPartyQueryIcpSubjectTypesResp 获取单位性质响应
type ThirdPartyQueryIcpSubjectTypesResp struct {
	MpBaseResp
	Items []ThirdPartyQueryIcpSubjectTypesItem `json:"items"` // 单位性质列表
}

// ThirdPartyQueryIcpNrlxTypesItem 前置审批项类型项
type ThirdPartyQueryIcpNrlxTypesItem struct {
	Type int    `json:"type"` // 前置审批项类型id
	Name string `json:"name"` // 名称
}

// ThirdPartyQueryIcpNrlxTypesResp 获取前置审批项类型响应
type ThirdPartyQueryIcpNrlxTypesResp struct {
	MpBaseResp
	Items []ThirdPartyQueryIcpNrlxTypesItem `json:"items"` // 前置审批项类型列表
}

// ThirdPartyGetCodePageResp 获取已上传的代码页面列表响应
type ThirdPartyGetCodePageResp struct {
	MpBaseResp
	PageList []string `json:"page_list"` // 页面配置列表
}

// ThirdPartyCommitData 上传代码并生成体验版请求参数
// 使用流程: 先通过addToTemplate添加草稿到模板库 -> 通过getTemplateList获取template_id -> 调用本接口
type ThirdPartyCommitData struct {
	TemplateID  int    `json:"template_id"`  // 代码库中的代码模板ID
	ExtJSON     string `json:"ext_json"`     // ext.json配置文件内容（JSON字符串格式）
	UserVersion string `json:"user_version"` // 代码版本号（长度不超过64个字符）
	UserDesc    string `json:"user_desc"`    // 代码描述
}

// ThirdPartySubmitAuditItem 审核项
type ThirdPartySubmitAuditItem struct {
	Address     string `json:"address"`      // 小程序页面路径
	Tag         string `json:"tag"`          // 小程序标签，用空格分隔，至多10个，每个长度至多20
	FirstClass  string `json:"first_class"`  // 一级类目名称
	SecondClass string `json:"second_class"` // 二级类目名称
	ThirdClass  string `json:"third_class"`  // 三级类目名称
	Title       string `json:"title"`        // 小程序页面标题，长度至多32
	FirstID     int    `json:"first_id"`     // 一级类目id
	SecondID    int    `json:"second_id"`    // 二级类目id
	ThirdID     int    `json:"third_id"`     // 三级类目id
}

// ThirdPartySubmitAuditPreviewInfo 预览信息
type ThirdPartySubmitAuditPreviewInfo struct {
	VideoIDList []string `json:"video_id_list"` // 录屏mediaid列表
	PicIDList   []string `json:"pic_id_list"`   // 截屏mediaid列表
}

// ThirdPartySubmitAuditUgcDeclare 用户生成内容场景（UGC）信息安全声明
// scene枚举: 0=不涉及用户生成内容, 1=用户资料, 2=图片, 3=视频, 4=文本, 5=音频
// method枚举: 1=使用平台建议的内容安全API, 2=使用其他的内容审核产品, 3=通过人工审核把关, 4=未做内容审核把关
type ThirdPartySubmitAuditUgcDeclare struct {
	Scene          []int  `json:"scene"`            // UGC场景（可多选，0表示不涉及）
	Method         []int  `json:"method"`           // 内容安全机制
	OtherSceneDesc string `json:"other_scene_desc"` // 当scene选其他时的说明，不超过256字
	HasAuditTeam   int    `json:"has_audit_team"`   // 是否有审核团队（0=无，1=有）
	AuditDesc      string `json:"audit_desc"`       // 当前对UGC内容的审核机制说明，不超过256字
}

// ThirdPartySubmitAuditData 提交代码审核请求参数
type ThirdPartySubmitAuditData struct {
	ItemList         []ThirdPartySubmitAuditItem       `json:"item_list"`           // 审核项列表（至多5项）
	FeedbackInfo     string                            `json:"feedback_info"`       // 反馈内容，至多200字（只有上个版本被驳回时可用）
	FeedbackStuff    string                            `json:"feedback_stuff"`      // 用|分割的media_id列表，至多5张图片（只有上个版本被驳回时可用）
	VersionDesc      string                            `json:"version_desc"`        // 小程序版本说明和功能解释
	PreviewInfo      *ThirdPartySubmitAuditPreviewInfo `json:"preview_info"`        // 预览信息
	UgcDeclare       *ThirdPartySubmitAuditUgcDeclare  `json:"ugc_declare"`         // UGC信息安全声明
	PrivacyApiNotUse bool                              `json:"privacy_api_not_use"` // 声明是否不使用代码中检测出但未配置的隐私相关接口
	OrderPath        string                            `json:"order_path"`          // 订单中心path
}

// ThirdPartySubmitAuditResp 提交代码审核响应
type ThirdPartySubmitAuditResp struct {
	MpBaseResp
	AuditID int64 `json:"auditid"` // 审核编号
}

// ThirdPartyGetAuditStatusData 查询审核单状态请求参数
type ThirdPartyGetAuditStatusData struct {
	AuditID int64 `json:"auditid"` // 提交审核时获得的审核id
}

// ThirdPartyGetAuditStatusResp 查询审核单状态响应
// status枚举: 0=审核成功, 1=审核被拒绝, 2=审核中, 3=已撤回, 4=审核延后
type ThirdPartyGetAuditStatusResp struct {
	MpBaseResp
	Status     int    `json:"status"`     // 审核状态
	Reason     string `json:"reason"`     // 拒绝原因(status=1)或延后原因(status=4)
	Screenshot string `json:"screenshot"` // 审核失败的小程序截图示例，用竖线分隔的media_id列表
}

// ThirdPartySetVisitStatusData 设置小程序服务状态请求参数
// action枚举: "close"=不可见, "open"=可见
type ThirdPartySetVisitStatusData struct {
	Action string `json:"action"` // 设置可访问状态（"close"=不可见，"open"=可见）
}

// ThirdPartyGetVisitStatusResp 查询小程序服务状态响应
// status枚举: 0=已暂停服务, 1=未暂停服务
type ThirdPartyGetVisitStatusResp struct {
	MpBaseResp
	Status int `json:"status"` // 服务状态（0=已暂停服务，1=未暂停服务）
}

// ThirdPartySetSupportVersionData 设置最低基础库版本请求参数
type ThirdPartySetSupportVersionData struct {
	Version string `json:"version"` // 已发布的基础库版本号
}

// ThirdPartyGetVersionInfoExpInfo 体验版信息
type ThirdPartyGetVersionInfoExpInfo struct {
	ExpTime    int64  `json:"exp_time"`    // 提交体验版的时间
	ExpVersion string `json:"exp_version"` // 体验版版本信息
	ExpDesc    string `json:"exp_desc"`    // 体验版版本描述
}

// ThirdPartyGetVersionInfoReleaseInfo 线上版信息
type ThirdPartyGetVersionInfoReleaseInfo struct {
	ReleaseTime    int64  `json:"release_time"`    // 发布线上版的时间
	ReleaseVersion string `json:"release_version"` // 线上版版本信息
	ReleaseDesc    string `json:"release_desc"`    // 线上版本描述
}

// ThirdPartyGetVersionInfoResp 查询小程序版本信息响应
type ThirdPartyGetVersionInfoResp struct {
	MpBaseResp
	ExpInfo     *ThirdPartyGetVersionInfoExpInfo     `json:"exp_info"`     // 体验版信息
	ReleaseInfo *ThirdPartyGetVersionInfoReleaseInfo `json:"release_info"` // 线上版信息
}

// ThirdPartyGetLatestAuditStatusResp 查询最新一次审核单状态响应
// status枚举: 0=审核成功, 1=审核被拒绝, 2=审核中, 3=已撤回, 4=审核延后
type ThirdPartyGetLatestAuditStatusResp struct {
	MpBaseResp
	AuditID         int64  `json:"auditid"`           // 最新的审核id
	Status          int    `json:"status"`            // 审核状态
	Reason          string `json:"reason"`            // 审核被拒绝时的拒绝原因
	ScreenShot      string `json:"ScreenShot"`        // 审核失败的小程序截图示例，用竖线分隔的media_id列表
	UserVersion     string `json:"user_version"`      // 审核版本
	UserDesc        string `json:"user_desc"`         // 版本描述
	SubmitAuditTime int64  `json:"submit_audit_time"` // 提交审核的时间戳
}

// ThirdPartyUploadMediaToCodeAuditResp 上传提审素材响应
type ThirdPartyUploadMediaToCodeAuditResp struct {
	MpBaseResp
	Type    string `json:"type"`    // 类型（image/video）
	MediaID string `json:"mediaid"` // 媒体id（有效期三天，过期需要重新上传）
}

// ThirdPartyGetCodePrivacyInfoResp 获取隐私接口检测结果响应
type ThirdPartyGetCodePrivacyInfoResp struct {
	MpBaseResp
	WithoutAuthList []string `json:"without_auth_list"` // 没权限的隐私接口的api英文名
	WithoutConfList []string `json:"without_conf_list"` // 没配置的隐私接口的api英文名
}

// ThirdPartyGetIllegalRecordsData 获取小程序违规处罚记录请求参数
type ThirdPartyGetIllegalRecordsData struct {
	StartTime int64 `json:"start_time"` // 查询时间段的开始时间（不填表示end_time之前90天内）
	EndTime   int64 `json:"end_time"`   // 查询时间段的结束时间（不填表示start_time之后90天内）
}

// ThirdPartyGetIllegalRecordsItem 违规处罚记录项
type ThirdPartyGetIllegalRecordsItem struct {
	IllegalRecordID string `json:"illegal_record_id"` // 违规处罚记录id
	CreateTime      int64  `json:"create_time"`       // 违规处罚时间
	IllegalReason   string `json:"illegal_reason"`    // 违规原因
	IllegalContent  string `json:"illegal_content"`   // 违规内容
	RuleURL         string `json:"rule_url"`          // 规则链接
	RuleName        string `json:"rule_name"`         // 违反的规则名称
}

// ThirdPartyGetIllegalRecordsResp 获取小程序违规处罚记录响应
type ThirdPartyGetIllegalRecordsResp struct {
	MpBaseResp
	Records []ThirdPartyGetIllegalRecordsItem `json:"records"` // 违规处罚记录列表
}

// ThirdPartyGetTemplateListQuery 获取模板库模板列表请求参数
// template_type枚举: 0=普通模板, 1=标准模板；不填则返回全部
// 示例: ThirdPartyGetTemplateListQuery{TemplateType: 1}
// 示例(获取全部): ThirdPartyGetTemplateListQuery{}
type ThirdPartyGetTemplateListQuery struct {
	TemplateType int `url:"template_type"` // 模板类型（0=普通模板，1=标准模板，不填返回全部）
}

// ThirdPartyTemplateCategoryItem 模板类目信息（标准模板才有，普通模板为空数组）
type ThirdPartyTemplateCategoryItem struct {
	Address     string `json:"address"`      // 小程序页面路径（可通过getCodePage接口获得）
	Tag         string `json:"tag"`          // 小程序标签，用空格分隔，至多10个，每个长度至多20
	FirstClass  string `json:"first_class"`  // 一级类目名称（可通过getAllCategoryName接口获取）
	SecondClass string `json:"second_class"` // 二级类目名称（可通过getAllCategoryName接口获取）
	ThirdClass  string `json:"third_class"`  // 三级类目名称（可通过getAllCategoryName接口获取）
	Title       string `json:"title"`        // 小程序页面标题，长度至多32
	FirstID     int    `json:"first_id"`     // 一级类目id（可通过getAllCategoryName接口获取）
	SecondID    int    `json:"second_id"`    // 二级类目id（可通过getAllCategoryName接口获取）
	ThirdID     int    `json:"third_id"`     // 三级类目id（可通过getAllCategoryName接口获取）
}

// ThirdPartyTemplateItem 模板信息项
// template_type枚举: 0=普通模板, 1=标准模板
// audit_status枚举: 0=未提审核, 1=审核中, 2=审核驳回, 3=审核通过, 4=提审中, 5=提审失败（仅标准模板返回）
type ThirdPartyTemplateItem struct {
	CreateTime             int64                            `json:"create_time"`              // 开发者上传草稿时间戳
	UserVersion            string                           `json:"user_version"`             // 版本号（开发者自定义字段）
	UserDesc               string                           `json:"user_desc"`                // 版本描述（开发者自定义字段）
	TemplateID             int                              `json:"template_id"`              // 模板id
	DraftID                int                              `json:"draft_id"`                 // 草稿id
	SourceMiniprogramAppid string                           `json:"source_miniprogram_appid"` // 开发小程序的appid
	SourceMiniprogram      string                           `json:"source_miniprogram"`       // 开发小程序的名称
	Developer              string                           `json:"developer"`                // 开发者
	TemplateType           int                              `json:"template_type"`            // 模板类型（0=普通模板，1=标准模板）
	CategoryList           []ThirdPartyTemplateCategoryItem `json:"category_list"`            // 标准模板的类目信息；普通模板为空数组
	AuditScene             int                              `json:"audit_scene,omitempty"`    // 标准模板的场景标签；普通模板不返回该值
	AuditStatus            int                              `json:"audit_status,omitempty"`   // 标准模板的审核状态；普通模板不返回该值
	Reason                 string                           `json:"reason,omitempty"`         // 标准模板的审核驳回原因；普通模板不返回该值
}

// ThirdPartyGetTemplateListResp 获取模板库模板列表响应
// 示例返回: ThirdPartyGetTemplateListResp{TemplateList: []ThirdPartyTemplateItem{...}}
type ThirdPartyGetTemplateListResp struct {
	MpBaseResp
	TemplateList []ThirdPartyTemplateItem `json:"template_list"` // 模板信息列表
}
