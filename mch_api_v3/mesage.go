package mch_api_v3

type Message struct {
	MessageContent struct {
		MerchantCode        string `json:"merchant_code"`
		MerchantCompanyName string `json:"merchant_company_name"`
		BusinessTime        string `json:"business_time"`
		BusinessCode        string `json:"business_code"`
		BusinessState       string `json:"business_state"`
		Remark              string `json:"remark"`
	} `json:"message_content"`
	TopicName struct {
		TopicChineseName string `json:"topic_chinese_name"`
	} `json:"topic_name"`
}
