package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// OAuthToken OAuth令牌结构
type OAuthToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	TokenType    string `json:"token_type"`
	ResourceURL  string `json:"resource_url,omitempty"`
}

// DeviceCodeResponse 设备码响应
type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationUri         string `json:"verification_uri"`
	VerificationUriComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Constants 常量定义
const (
	QWEN_CLIENT_ID = "f0304373b74a44d2b584a3fb70ca9e56"
	QWEN_SCOPE     = "openid profile email model.completion"
	QWEN_BASE_URL  = "https://chat.qwen.ai"
)

// Config 配置管理
type Config struct {
	TokenFilePath string
	VeriferPath   string
}

// NewConfig 创建配置
func NewConfig() (*Config, error) {
	usr, err := user.Current()
	if err != nil {
		return nil, err
	}

	configDir := filepath.Join(usr.HomeDir, ".config", "qwen-oauth-go")
	err = os.MkdirAll(configDir, 0755)
	if err != nil {
		return nil, err
	}

	return &Config{
		TokenFilePath: filepath.Join(configDir, "token.json"),
		VeriferPath:   filepath.Join(configDir, "verifier.tmp"),
	}, nil
}

// TokenManager 令牌管理器
type TokenManager struct {
	config *Config
}

// NewTokenManager 创建令牌管理器
func NewTokenManager() (*TokenManager, error) {
	config, err := NewConfig()
	if err != nil {
		return nil, err
	}

	return &TokenManager{config: config}, nil
}

// SaveToken 保存令牌到文件
func (tm *TokenManager) SaveToken(token OAuthToken) error {
	data, err := json.MarshalIndent(token, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(tm.config.TokenFilePath, data, 0600) // 只有所有者可读写
}

// LoadToken 从文件加载令牌
func (tm *TokenManager) LoadToken() (*OAuthToken, error) {
	data, err := os.ReadFile(tm.config.TokenFilePath)
	if err != nil {
		return nil, err
	}

	var token OAuthToken
	err = json.Unmarshal(data, &token)
	if err != nil {
		return nil, err
	}

	return &token, nil
}

// HasValidToken 检查是否有有效令牌
func (tm *TokenManager) HasValidToken() bool {
	token, err := tm.LoadToken()
	if err != nil {
		return false
	}
	return !token.IsExpired()
}

// IsExpired 检查令牌是否过期
func (t *OAuthToken) IsExpired() bool {
	return time.Now().Unix() >= t.ExpiresAt
}

// SaveVerifier 保存PKCE验证器
func (tm *TokenManager) SaveVerifier(verifier string) error {
	return os.WriteFile(tm.config.VeriferPath, []byte(verifier), 0600)
}

// LoadVerifier 加载PKCE验证器
func (tm *TokenManager) LoadVerifier() (string, error) {
	data, err := os.ReadFile(tm.config.VeriferPath)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// DeleteVerifier 删除PKCE验证器
func (tm *TokenManager) DeleteVerifier() error {
	return os.Remove(tm.config.VeriferPath)
}

// OAuthClient OAuth客户端
type OAuthClient struct {
	manager *TokenManager
}

// NewOAuthClient 创建OAuth客户端
func NewOAuthClient() (*OAuthClient, error) {
	manager, err := NewTokenManager()
	if err != nil {
		return nil, err
	}

	return &OAuthClient{manager: manager}, nil
}

// GeneratePKCE 生成PKCE挑战码和验证器
func (oc *OAuthClient) GeneratePKCE() (verifier, challenge string, err error) {
	// 生成32字节随机字符串作为verifier
	verifierBytes := make([]byte, 32)
	_, err = rand.Read(verifierBytes)
	if err != nil {
		return "", "", err
	}

	verifier = base64.RawURLEncoding.EncodeToString(verifierBytes)

	// 使用SHA256生成challenge
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])

	return verifier, challenge, nil
}

// RequestDeviceCode 请求设备码
func (oc *OAuthClient) RequestDeviceCode() (*DeviceCodeResponse, error) {
	// 生成PKCE
	verifier, challenge, err := oc.GeneratePKCE()
	if err != nil {
		return nil, fmt.Errorf("failed to generate PKCE: %w", err)
	}

	// 保存verifier用于后续令牌请求
	err = oc.manager.SaveVerifier(verifier)
	if err != nil {
		return nil, fmt.Errorf("failed to save verifier: %w", err)
	}

	// 创建请求参数
	urlValues := url.Values{}
	urlValues.Add("client_id", QWEN_CLIENT_ID)
	urlValues.Add("scope", QWEN_SCOPE)
	urlValues.Add("code_challenge", challenge)
	urlValues.Add("code_challenge_method", "S256")

	resp, err := http.PostForm(QWEN_BASE_URL+"/api/v1/oauth2/device/code", urlValues)
	if err != nil {
		return nil, fmt.Errorf("failed to request device code: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("device code request failed: %d - %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var deviceResp DeviceCodeResponse
	err = json.Unmarshal(body, &deviceResp)
	if err != nil {
		return nil, fmt.Errorf("failed to parse device response: %w", err)
	}

	return &deviceResp, nil
}

// PollForToken 轮询令牌
func (oc *OAuthClient) PollForToken(deviceCode string) (*OAuthToken, error) {
	// 加载verifier
	verifier, err := oc.manager.LoadVerifier()
	if err != nil {
		return nil, fmt.Errorf("failed to load verifier: %w", err)
	}

	// 开始轮询
	start := time.Now()
	pollInterval := 5 * time.Second
	timeout := 30 * time.Minute

	fmt.Println("⏳ Waiting for authentication... (Press Ctrl+C to cancel)")

	for time.Since(start) < timeout {
		time.Sleep(pollInterval)

		urlValues := url.Values{}
		urlValues.Add("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
		urlValues.Add("client_id", QWEN_CLIENT_ID)
		urlValues.Add("device_code", deviceCode)
		urlValues.Add("code_verifier", verifier)

		resp, err := http.PostForm(QWEN_BASE_URL+"/api/v1/oauth2/token", urlValues)
		if err != nil {
			return nil, fmt.Errorf("failed to request token: %w", err)
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to read token response: %w", err)
		}

		if resp.StatusCode == http.StatusOK {
			// 成功获取令牌
			var tokenResp struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				ExpiresIn    int    `json:"expires_in"`
				TokenType    string `json:"token_type"`
				ResourceURL  string `json:"resource_url"`
			}

			err = json.Unmarshal(body, &tokenResp)
			if err != nil {
				return nil, fmt.Errorf("failed to parse token response: %w", err)
			}

			token := OAuthToken{
				AccessToken:  tokenResp.AccessToken,
				RefreshToken: tokenResp.RefreshToken,
				ExpiresAt:    time.Now().Unix() + int64(tokenResp.ExpiresIn),
				TokenType:    tokenResp.TokenType,
				ResourceURL:  tokenResp.ResourceURL,
			}

			return &token, nil
		} else {
			// 解析错误响应
			var errorResp map[string]interface{}
			json.Unmarshal(body, &errorResp)

			errorStr, ok := errorResp["error"].(string)
			if ok {
				switch errorStr {
				case "authorization_pending":
					// 继续轮询
					continue
				case "slow_down":
					// 增加轮询间隔
					pollInterval = time.Duration(float64(pollInterval) * 1.5)
					if pollInterval > 30*time.Second {
						pollInterval = 30 * time.Second
					}
					continue
				default:
					return nil, fmt.Errorf("token request failed: %s - %s", 
						errorStr, errorResp["error_description"])
				}
			} else {
				return nil, fmt.Errorf("token request failed: %d - %s", 
					resp.StatusCode, string(body))
			}
		}
	}

	return nil, fmt.Errorf("authentication timed out after %v", timeout)
}

// Authenticate 执行完整认证流程
func (oc *OAuthClient) Authenticate() error {
	fmt.Println("🚀 Starting Qwen OAuth Authentication...")
	fmt.Println("Client ID:", QWEN_CLIENT_ID)
	fmt.Println("Scope:", QWEN_SCOPE)
	fmt.Println()

	// 1. 请求设备码
	fmt.Println("1. Requesting device code...")
	deviceResp, err := oc.RequestDeviceCode()
	if err != nil {
		return fmt.Errorf("failed to request device code: %w", err)
	}

	// 2. 显示认证信息
	verificationURL := deviceResp.VerificationUriComplete
	if verificationURL == "" {
		verificationURL = deviceResp.VerificationUri
	}

	fmt.Println("2. Authentication required:")
	fmt.Println("   =============================================")
	fmt.Printf("   🌐 Visit: %s\n", verificationURL)
	fmt.Printf("   🔑 Enter code: %s\n", deviceResp.UserCode)
	fmt.Println("   =============================================")
	fmt.Println()

	// 3. 轮询令牌
	fmt.Println("3. Waiting for authentication...")
	token, err := oc.PollForToken(deviceResp.DeviceCode)
	if err != nil {
		// 清理verifier文件
		oc.manager.DeleteVerifier()
		return fmt.Errorf("failed to get token: %w", err)
	}

	// 4. 清理verifier文件
	err = oc.manager.DeleteVerifier()
	if err != nil {
		fmt.Printf("Warning: failed to delete verifier file: %v\n", err)
	}

	// 5. 保存令牌
	err = oc.manager.SaveToken(*token)
	if err != nil {
		return fmt.Errorf("failed to save token: %w", err)
	}

	fmt.Println("✅ Authentication successful!")
	fmt.Printf("🔒 Token saved securely to: %s\n", oc.manager.config.TokenFilePath)
	fmt.Printf("⏰ Token expires at: %s\n", time.Unix(token.ExpiresAt, 0).Format(time.RFC3339))
	fmt.Printf("🔑 Access Token: %s...\n", token.AccessToken[:20])

	return nil
}

// GetValidToken 获取有效令牌（如果过期则重新认证）
func (oc *OAuthClient) GetValidToken() (*OAuthToken, error) {
	// 检查是否有有效令牌
	if oc.manager.HasValidToken() {
		token, err := oc.manager.LoadToken()
		if err != nil {
			return nil, fmt.Errorf("failed to load token: %w", err)
		}
		return token, nil
	}

	// 令牌不存在或已过期，需要重新认证
	fmt.Println("🔒 No valid token found or token has expired. Starting authentication...")
	err := oc.Authenticate()
	if err != nil {
		return nil, fmt.Errorf("authentication failed: %w", err)
	}

	// 加载新令牌
	token, err := oc.manager.LoadToken()
	if err != nil {
		return nil, fmt.Errorf("failed to load new token: %w", err)
	}

	return token, nil
}

// 使用令牌调用API的示例
func (oc *OAuthClient) UseTokenForAPI() error {
	token, err := oc.GetValidToken()
	if err != nil {
		return fmt.Errorf("failed to get valid token: %w", err)
	}

	fmt.Println("Using token to call API...")
	fmt.Printf("Access Token: %s...\n", token.AccessToken[:20])
	fmt.Printf("Expires At: %s\n", time.Unix(token.ExpiresAt, 0).Format(time.RFC3339))

	// 这里可以使用令牌调用实际的API
	// 示例: 调用Qwen模型API
	/*
		client := &http.Client{}
		req, err := http.NewRequest("POST", "https://dashscope.aliyuncs.com/api/v1/services/aigc/text-generation/generation", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token.AccessToken))
		req.Header.Set("Content-Type", "application/json")
	*/

	fmt.Println("✅ Token is ready for API usage")
	return nil
}

// CLI 命令行界面
func (oc *OAuthClient) CLI() {
	fmt.Println("🤖 Qwen OAuth CLI Tool")
	fmt.Println("Available commands: auth, check, use, clear, exit")
	fmt.Println()

	scanner := bufio.NewScanner(os.Stdin)

	for {
		fmt.Print("qwen-oauth> ")
		if !scanner.Scan() {
			break
		}

		input := strings.TrimSpace(scanner.Text())
		command := strings.ToLower(input)

		switch command {
		case "auth", "authenticate":
			err := oc.Authenticate()
			if err != nil {
				fmt.Printf("❌ Error: %v\n", err)
			} else {
				fmt.Println("✅ Authentication completed successfully!\n")
			}

		case "check", "status":
			if oc.manager.HasValidToken() {
				token, _ := oc.manager.LoadToken()
				expiresAt := time.Unix(token.ExpiresAt, 0)
				fmt.Printf("✅ Valid token found\n")
				fmt.Printf("   Expires at: %s\n", expiresAt.Format(time.RFC3339))
				fmt.Printf("   Remaining: %v\n", time.Until(expiresAt))
				fmt.Printf("   Access Token: %s...\n", token.AccessToken[:20])
			} else {
				fmt.Println("❌ No valid token found")
			}
			fmt.Println()

		case "use", "call-api":
			err := oc.UseTokenForAPI()
			if err != nil {
				fmt.Printf("❌ Error: %v\n", err)
			} else {
				fmt.Println("✅ Token ready for API usage\n")
			}

		case "clear", "logout":
			err := os.Remove(oc.manager.config.TokenFilePath)
			if err != nil {
				fmt.Printf("❌ Error clearing token: %v\n", err)
			} else {
				fmt.Println("✅ Token cleared successfully\n")
			}

		case "help":
			fmt.Println("Available commands:")
			fmt.Println("  auth     - Start authentication flow")
			fmt.Println("  check    - Check token status")
			fmt.Println("  use      - Use token for API calls")
			fmt.Println("  clear    - Clear stored token")
			fmt.Println("  exit     - Exit the program")
			fmt.Println("  help     - Show this help\n")

		case "exit", "quit", "q":
			fmt.Println("👋 Goodbye!")
			return

		case "":
			continue

		default:
			fmt.Printf("Unknown command: %s\n", command)
			fmt.Println("Type 'help' for available commands\n")
		}
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("Error reading input: %v\n", err)
	}
}

func main() {
	client, err := NewOAuthClient()
	if err != nil {
		fmt.Printf("❌ Failed to initialize OAuth client: %v\n", err)
		os.Exit(1)
	}

	// 检查命令行参数
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "auth":
			err := client.Authenticate()
			if err != nil {
				fmt.Printf("❌ Authentication failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("✅ Authentication completed successfully!")

		case "check":
			if client.manager.HasValidToken() {
				token, _ := client.manager.LoadToken()
				expiresAt := time.Unix(token.ExpiresAt, 0)
				fmt.Printf("✅ Valid token found\n")
				fmt.Printf("   Expires at: %s\n", expiresAt.Format(time.RFC3339))
				fmt.Printf("   Remaining: %v\n", time.Until(expiresAt))
			} else {
				fmt.Println("❌ No valid token found")
			}

		case "use":
			err := client.UseTokenForAPI()
			if err != nil {
				fmt.Printf("❌ Error: %v\n", err)
				os.Exit(1)
			}

		case "clear":
			err := os.Remove(client.manager.config.TokenFilePath)
			if err != nil {
				fmt.Printf("❌ Error clearing token: %v\n", err)
			} else {
				fmt.Println("✅ Token cleared successfully")
			}

		default:
			fmt.Println("Usage: go run main.go [auth|check|use|clear]")
			fmt.Println("Or run without arguments for interactive mode")
		}
	} else {
		// 启动交互式CLI
		client.CLI()
	}
}