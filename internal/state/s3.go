package state

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

// maxListPageBytes bounds one ListObjects page (at most 1000 keys).
const maxListPageBytes = 16 << 20

var ErrObjectNotFound = errors.New("S3 object not found")

// S3Client is a minimal path-style AWS SigV4 client backed by Go stdlib only.
type S3Client struct {
	endpoint  *url.URL
	bucket    string
	region    string
	accessKey string
	secretKey string
	http      *http.Client
}

func NewS3Client(cfg model.S3Config) (*S3Client, error) {
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("invalid S3 endpoint URL")
	}
	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return nil, errors.New("S3 bucket is required")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("S3 credentials are required")
	}
	return &S3Client{
		endpoint:  u,
		bucket:    bucket,
		region:    region,
		accessKey: cfg.AccessKey,
		secretKey: cfg.SecretKey,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
				ResponseHeaderTimeout: 30 * time.Second,
				// Clients are created per operation; without this each one would
				// leak its idle connection.
				IdleConnTimeout: 30 * time.Second,
			},
		},
	}, nil
}

func (c *S3Client) HeadBucket(ctx context.Context) error {
	req, err := c.newSignedRequest(ctx, http.MethodHead, "/"+c.bucket, nil, "", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("S3 HEAD /%s failed: HTTP %d", c.bucket, resp.StatusCode)
	}
	return nil
}

// HeadObject reports whether key exists.
func (c *S3Client) HeadObject(ctx context.Context, key string) (bool, error) {
	key = strings.TrimLeft(key, "/")
	req, err := c.newSignedRequest(ctx, http.MethodHead, "/"+c.bucket+"/"+key, nil, "", nil)
	if err != nil {
		return false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("S3 HEAD %s failed: HTTP %d", key, resp.StatusCode)
}

func (c *S3Client) PutObject(ctx context.Context, key string, data []byte) error {
	key = strings.TrimLeft(key, "/")
	req, err := c.newSignedRequest(ctx, http.MethodPut, "/"+c.bucket+"/"+key, nil, "application/gzip", data)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("S3 PUT %s failed: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (c *S3Client) GetObject(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	key = strings.TrimLeft(key, "/")
	req, err := c.newSignedRequest(ctx, http.MethodGet, "/"+c.bucket+"/"+key, nil, "", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%w: GET %s: %s", ErrObjectNotFound, key, strings.TrimSpace(string(msg)))
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("S3 GET %s failed: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, ErrStateLimitExceeded
		}
		return data, nil
	}
	return io.ReadAll(resp.Body)
}

// ListObjects returns every key under prefix, following pagination.
func (c *S3Client) ListObjects(ctx context.Context, prefix string) ([]string, error) {
	query := url.Values{"list-type": {"2"}, "prefix": {strings.TrimLeft(prefix, "/")}}
	var keys []string
	for {
		page, err := c.listPage(ctx, query)
		if err != nil {
			return nil, err
		}
		for _, obj := range page.Contents {
			keys = append(keys, obj.Key)
		}
		if !page.IsTruncated {
			return keys, nil
		}
		// Without a token the next request would fetch the first page again, forever.
		if page.NextContinuationToken == "" {
			return nil, fmt.Errorf("S3 LIST /%s failed: truncated response without continuation token", c.bucket)
		}
		query.Set("continuation-token", page.NextContinuationToken)
	}
}

type listBucketResult struct {
	IsTruncated           bool
	NextContinuationToken string
	Contents              []struct{ Key string }
}

func (c *S3Client) listPage(ctx context.Context, query url.Values) (*listBucketResult, error) {
	req, err := c.newSignedRequest(ctx, http.MethodGet, "/"+c.bucket, query, "", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("S3 LIST /%s failed: HTTP %d: %s", c.bucket, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var page listBucketResult
	if err := xml.NewDecoder(io.LimitReader(resp.Body, maxListPageBytes)).Decode(&page); err != nil {
		return nil, fmt.Errorf("S3 LIST /%s: decode response: %w", c.bucket, err)
	}
	return &page, nil
}

// DeleteObject removes key; deleting a missing object is not an error.
func (c *S3Client) DeleteObject(ctx context.Context, key string) error {
	key = strings.TrimLeft(key, "/")
	req, err := c.newSignedRequest(ctx, http.MethodDelete, "/"+c.bucket+"/"+key, nil, "", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("S3 DELETE %s failed: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (c *S3Client) newSignedRequest(ctx context.Context, method, rawPath string, query url.Values, contentType string, body []byte) (*http.Request, error) {
	encPath := encodeS3Path(rawPath)
	// The server signs the path it receives, including any endpoint path prefix.
	canonPath := strings.TrimRight(c.endpoint.EscapedPath(), "/") + encPath
	canonQuery := canonicalQueryString(query)
	fullURL := strings.TrimRight(c.endpoint.String(), "/") + encPath
	if canonQuery != "" {
		fullURL += "?" + canonQuery
	}
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, r)
	if err != nil {
		return nil, err
	}
	req.Host = c.endpoint.Host
	if body != nil {
		req.ContentLength = int64(len(body))
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(body)

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	headers := map[string]string{
		"host":                 c.endpoint.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if contentType != "" {
		headers["content-type"] = contentType
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headers[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonReq := strings.Join([]string{
		method,
		canonPath,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	sigKey := deriveSigningKey(c.secretKey, dateStamp, c.region, "s3")
	sig := hex.EncodeToString(hmacSHA256(sigKey, stringToSign))
	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", auth)
	return req, nil
}

func encodeS3Path(p string) string {
	return encodeRFC3986(p, true)
}

// canonicalQueryString is hand-rolled because url.Values.Encode writes spaces
// as "+", which breaks SigV4 signatures.
func canonicalQueryString(query url.Values) string {
	var pairs [][2]string
	for k, vals := range query {
		for _, v := range vals {
			pairs = append(pairs, [2]string{encodeRFC3986(k, false), encodeRFC3986(v, false)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] != pairs[j][0] {
			return pairs[i][0] < pairs[j][0]
		}
		return pairs[i][1] < pairs[j][1]
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p[0] + "=" + p[1]
	}
	return strings.Join(parts, "&")
}

func encodeRFC3986(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' || (ch == '/' && keepSlash) {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}
