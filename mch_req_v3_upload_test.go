package wx

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/blusewang/wx/mch_api_v3"
)

func testMchAccount(t *testing.T) *MchAccount {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wx-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pubDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	ma := NewMchAccount(
		"1900000000",
		MchWithCertPEM(certPEM, keyPEM),
		MchWithV3Secret(strings.Repeat("a", 32)),
		MchWithPublicKey(pubDER, "PUB_KEY_ID_TEST"),
	)
	if ma.Err != nil {
		t.Fatal(ma.Err)
	}
	return ma
}

func TestUploadSetsMultipartBoundaryAndImageContentType(t *testing.T) {
	var gotCT string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Request-ID", "test")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{\"code\":\"PARAM_ERROR\",\"message\":\"test\"}"))
	}))
	t.Cleanup(srv.Close)

	ma := testMchAccount(t)
	err := ma.NewMchReqV3(mch_api_v3.MchApiV3(srv.URL)).Upload(context.Background(), "photo.png", []byte("PNGDATA"))
	if err == nil {
		t.Fatal("expected server error after capturing the request")
	}
	if gotCT == "" {
		t.Fatal("request was not captured")
	}

	mediatype, params, err := mime.ParseMediaType(gotCT)
	if err != nil {
		t.Fatalf("Content-Type %q: %v", gotCT, err)
	}
	if mediatype != "multipart/form-data" {
		t.Fatalf("media type = %q", mediatype)
	}
	if params["boundary"] == "" {
		t.Fatalf("missing boundary in %q", gotCT)
	}

	reader := multipart.NewReader(strings.NewReader(string(gotBody)), params["boundary"])
	var fileCT string
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("multipart parse: %v (Content-Type=%q)", err, gotCT)
		}
		if part.FormName() == "file" {
			fileCT = part.Header.Get("Content-Type")
		}
		_, _ = io.Copy(io.Discard, part)
		_ = part.Close()
	}
	if fileCT != "image/png" {
		t.Fatalf("file Content-Type = %q, want image/png", fileCT)
	}
}
