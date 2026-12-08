package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
)

type accessConfig struct {
	ServerURL string `json:"serverUrl"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Insecure  bool   `json:"allowInsecureConnections"`
}

type deployConfig struct{}

type session struct {
	SID       string
	Challenge string
	BlockTime int
}

func deploy(ctx context.Context, access accessConfig, _ deployConfig, cert, key string, _ *slog.Logger) error {
	if access.Username == "" || access.Password == "" {
		return fmt.Errorf("username and password are required")
	}
	if access.ServerURL == "" {
		access.ServerURL = "https://fritz.box"
	}
	client, err := newAPIClient(access.ServerURL, true, access.Insecure)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	const loginRoute = "/login_sid.lua?version=2"
	challenge, err := readSession(ctx, client, http.MethodGet, loginRoute, nil, nil)
	if err != nil {
		return err
	}
	if challenge.BlockTime != 0 {
		return fmt.Errorf("FRITZ!Box is temporarily blocking logins (%d seconds)", challenge.BlockTime)
	}
	answer, err := challengeAnswer(challenge.Challenge, access.Password)
	if err != nil {
		return err
	}
	form := url.Values{"username": {access.Username}, "response": {answer}}
	headers := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	login, err := readSession(ctx, client, http.MethodPost, loginRoute, strings.NewReader(form.Encode()), headers)
	if err != nil {
		return err
	}
	if login.SID == "" || login.SID == "0000000000000000" {
		return fmt.Errorf("FRITZ!Box rejected the login")
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("sid", login.SID); err != nil {
		return err
	}
	if err := writer.WriteField("BoxCertPassword", ""); err != nil {
		return err
	}
	file, err := writer.CreateFormFile("BoxCertImportFile", "BoxCert.pem")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(file, strings.TrimRight(key, "\r\n")+"\n"+cert); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	headers.Set("Content-Type", writer.FormDataContentType())
	response, err := client.request(ctx, http.MethodPost, "/cgi-bin/firmwarecfg", &body, headers)
	if err != nil {
		return fmt.Errorf("import FRITZ!Box certificate: %w", err)
	}
	if err := response.checkStatus("import FRITZ!Box certificate"); err != nil {
		return err
	}
	bodyText := html.UnescapeString(string(response.body))
	for _, message := range []string{
		"Das SSL-Zertifikat wurde erfolgreich importiert.",
		"Import of the SSL certificate was successful.",
		"El certificado SSL se ha importado correctamente.",
		"Le certificat SSL a été importé.",
		"Il certificato SSL è stato importato.",
		"Il certificato SSL è stato importato correttamente.",
		"Import certyfikatu SSL został pomyślnie zakończony.",
	} {
		if strings.Contains(bodyText, message) {
			return nil
		}
	}
	return fmt.Errorf("FRITZ!Box did not confirm the certificate import")
}

func readSession(ctx context.Context, client *apiClient, method, route string, body io.Reader, headers http.Header) (session, error) {
	response, err := client.request(ctx, method, route, body, headers)
	if err != nil {
		return session{}, fmt.Errorf("log in to FRITZ!Box: %w", err)
	}
	if err := response.checkStatus("log in to FRITZ!Box"); err != nil {
		return session{}, err
	}
	var value session
	if err := xml.Unmarshal(response.body, &value); err != nil {
		return session{}, fmt.Errorf("invalid FRITZ!Box login response")
	}
	return value, nil
}

func challengeAnswer(challenge, password string) (string, error) {
	if challenge == "" {
		return "", fmt.Errorf("FRITZ!Box did not return a login challenge")
	}
	if !strings.HasPrefix(challenge, "2$") {
		// Older FRITZ!OS versions use MD5 of the UTF-16LE challenge and password.
		password = strings.Map(func(r rune) rune {
			if r > 255 {
				return '.'
			}
			return r
		}, password)
		var raw []byte
		for _, unit := range utf16.Encode([]rune(challenge + "-" + password)) {
			raw = binary.LittleEndian.AppendUint16(raw, unit)
		}
		hash := md5.Sum(raw)
		return challenge + "-" + hex.EncodeToString(hash[:]), nil
	}
	parts := strings.Split(challenge, "$")
	if len(parts) != 5 {
		return "", fmt.Errorf("invalid FRITZ!Box PBKDF2 challenge")
	}
	first, err := derive(password, parts[1], parts[2])
	if err != nil {
		return "", err
	}
	second, err := derive(string(first), parts[3], parts[4])
	if err != nil {
		return "", err
	}
	return parts[4] + "$" + hex.EncodeToString(second), nil
}

func derive(input, iterations, saltHex string) ([]byte, error) {
	count, countErr := strconv.Atoi(iterations)
	salt, saltErr := hex.DecodeString(saltHex)
	if countErr != nil || count < 1 || count > 1_000_000 || saltErr != nil || len(salt) == 0 {
		return nil, fmt.Errorf("invalid FRITZ!Box PBKDF2 challenge")
	}
	return pbkdf2.Key(sha256.New, input, salt, count, 32)
}
