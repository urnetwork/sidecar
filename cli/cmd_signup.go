// ur signup --agent (DESIGN-MCP.md §51.5; AGENTS-HANDOFF.md item 2; D-AG-2; CO-148; Q-AG-3): an agent signs itself up
// with no person. ur makes a Solana wallet key on the device, signs the api's wallet challenge with it, creates the
// network with `agent: true` (agent_only until a person attaches), and mints the agent's own key with the caps given.
// A paid sign-up (--buy with --payment-file, an x402 payment an x402 client signed) skips the per-source limit under
// the paid sign-ups' own daily budget; agents buy a Team month, a data pack or compute credit, never the Pro month.
// Without --payment-file, --buy prints the sku's x402 terms for the agent's x402 client and creates nothing.
//
// Secrets never pass through argv or stdout: the wallet key and the agent key are written to files under the
// instance's state directory, mode 0600, and ur prints their paths. The design keeps the wallet key in the keychain;
// until the second pass's keychain is on main, a file stands in (finish after the second pass merges: move both into
// the keychain through the daemon, as `ur login`'s key is held).

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "signup",
		usage:   "  ur signup --agent [--network=<name>] [--key-name=<name>] [--payment-cap=<usd>] [--spend-cap-day=<usd>] [--expires-days=<days>] [--locations=<codes>] [--buy=<sku>] [--payment-file=<path>]",
		summary: "sign an agent up with its own wallet key, with no person, and mint its key",
		run:     runUrSignup,
	})
}

// What one agent sign-up asks for.
type urAgentSignupArgs struct {
	ApiUrl      string
	NetworkName string
	KeyName     string
	// the key's policy (server model.AgentKeyPolicyArgs)
	PaymentCapUsd  *float64
	SpendCapDayUsd *float64
	ExpireTime     *time.Time
	Locations      []string
	// a paid sign-up: the sku, and the x402 PaymentPayload (base64) an x402 client signed
	BuySkuId string
	Payment  string
}

// What a sign-up made. The secrets are the caller's to store; nothing here prints them.
type urAgentSignupResult struct {
	NetworkId     string
	NetworkName   string
	WalletAddress string
	WalletSecret  ed25519.PrivateKey
	ApiKeyId      string
	ApiKey        string
	// a paid sign-up's settle transaction
	Transaction string
	// set instead of everything above when --buy had no payment: the 402's body, the sku's terms
	Terms json.RawMessage
}

var errUrAgentSignupNeedsPayment = errors.New("the sku's x402 terms are printed: pay them with an x402 client and run ur signup --agent again with --payment-file")

// Base58 (Bitcoin's alphabet), as Solana writes a public key.
func urBase58(data []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	value := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	mod := new(big.Int)
	out := []byte{}
	for 0 < value.Sign() {
		value.DivMod(value, base, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		out = append(out, alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// A network name an agent may take: "agent" and ten random letters and digits.
func urAgentNetworkName() (string, error) {
	b := make([]byte, 7)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agent" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))[:10], nil
}

// Posts body as JSON to the api's path, with bearer when set, and decodes the answer into out. A non-2xx answer is
// returned as its status and body, for the caller to read.
func urApiPost(ctx context.Context, client *http.Client, apiUrl string, path string, bearer string, body any, out any) (int, []byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiUrl, "/")+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return response.StatusCode, nil, err
	}
	if response.StatusCode/100 == 2 && out != nil {
		if err := json.Unmarshal(answer, out); err != nil {
			return response.StatusCode, answer, err
		}
	}
	return response.StatusCode, answer, nil
}

// The message of an api refusal, for an error.
func urApiRefusal(step string, status int, body []byte) error {
	message := strings.TrimSpace(string(body))
	var decoded struct {
		Error   any    `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &decoded) == nil {
		switch e := decoded.Error.(type) {
		case string:
			message = e
		case map[string]any:
			if m, ok := e["message"].(string); ok {
				message = m
			}
		}
		if decoded.Message != "" {
			message = decoded.Message
		}
	}
	if 512 < len(message) {
		message = message[:512]
	}
	return fmt.Errorf("%s refused (%d): %s", step, status, message)
}

// Signs an agent up: the wallet key, the challenge, the network, the key.
func urAgentSignup(ctx context.Context, client *http.Client, args *urAgentSignupArgs) (*urAgentSignupResult, error) {
	publicKey, secretKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	walletAddress := urBase58(publicKey)
	operator := ""
	if parsed, err := url.Parse(args.ApiUrl); err == nil {
		operator = parsed.Hostname()
	}

	var challenge struct {
		MessageTemplate string `json:"message_template"`
		Error           *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	status, body, err := urApiPost(ctx, client, args.ApiUrl, "/auth/wallet-challenge", "", map[string]any{
		"wallet_address": walletAddress,
		"blockchain":     "solana",
		"operator":       operator,
	}, &challenge)
	if err != nil {
		return nil, fmt.Errorf("the wallet challenge: %w", err)
	}
	if status/100 != 2 || challenge.MessageTemplate == "" {
		if challenge.Error != nil {
			return nil, fmt.Errorf("the wallet challenge refused: %s", challenge.Error.Message)
		}
		return nil, urApiRefusal("the wallet challenge", status, body)
	}
	signature := ed25519.Sign(secretKey, []byte(challenge.MessageTemplate))

	networkName := args.NetworkName
	if networkName == "" {
		if networkName, err = urAgentNetworkName(); err != nil {
			return nil, err
		}
	}
	create := map[string]any{
		"network_name": networkName,
		"terms":        true,
		"agent":        true,
		"wallet_auth": map[string]any{
			"wallet_address":   walletAddress,
			"wallet_signature": base64.StdEncoding.EncodeToString(signature),
			"wallet_message":   challenge.MessageTemplate,
			"blockchain":       "solana",
		},
	}
	if args.BuySkuId != "" {
		agentPayment := map[string]any{"sku_id": args.BuySkuId}
		if args.Payment != "" {
			agentPayment["payment"] = args.Payment
		}
		create["agent_payment"] = agentPayment
	}
	var created struct {
		Network *struct {
			ByJwt       string `json:"by_jwt"`
			NetworkId   string `json:"network_id"`
			NetworkName string `json:"network_name"`
		} `json:"network"`
		AgentPurchase *struct {
			Transaction string `json:"transaction"`
		} `json:"agent_purchase"`
	}
	status, body, err = urApiPost(ctx, client, args.ApiUrl, "/auth/network-create", "", create, &created)
	if err != nil {
		return nil, fmt.Errorf("the sign-up: %w", err)
	}
	if status == http.StatusPaymentRequired && args.Payment == "" {
		return &urAgentSignupResult{Terms: json.RawMessage(body)}, errUrAgentSignupNeedsPayment
	}
	if status/100 != 2 || created.Network == nil || created.Network.ByJwt == "" {
		return nil, urApiRefusal("the sign-up", status, body)
	}

	policy := map[string]any{}
	if args.PaymentCapUsd != nil {
		policy["payment_cap_usd"] = *args.PaymentCapUsd
	}
	if args.SpendCapDayUsd != nil {
		policy["spend_cap_day_usd"] = *args.SpendCapDayUsd
	}
	if args.ExpireTime != nil {
		policy["expire_time"] = args.ExpireTime.UTC().Format(time.RFC3339)
	}
	if 0 < len(args.Locations) {
		policy["locations"] = args.Locations
	}
	keyName := args.KeyName
	if keyName == "" {
		keyName = "agent"
	}
	var key struct {
		Id     string `json:"id"`
		ApiKey string `json:"api_key"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	status, body, err = urApiPost(ctx, client, args.ApiUrl, "/account/api-key", created.Network.ByJwt, map[string]any{
		"name":  keyName,
		"agent": policy,
	}, &key)
	if err != nil {
		return nil, fmt.Errorf("the agent key: %w", err)
	}
	if key.Error != nil {
		return nil, fmt.Errorf("the agent key refused: %s", key.Error.Message)
	}
	if status/100 != 2 || key.ApiKey == "" {
		return nil, urApiRefusal("the agent key", status, body)
	}

	result := &urAgentSignupResult{
		NetworkId:     created.Network.NetworkId,
		NetworkName:   created.Network.NetworkName,
		WalletAddress: walletAddress,
		WalletSecret:  secretKey,
		ApiKeyId:      key.Id,
		ApiKey:        key.ApiKey,
	}
	if created.AgentPurchase != nil {
		result.Transaction = created.AgentPurchase.Transaction
	}
	return result, nil
}

// Writes data to path, mode 0600, refusing to replace a file that is there.
func urWriteSecretFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func urOptionalFloat(options docopt.Opts, name string) (*float64, error) {
	text, _ := options.String(name)
	if text == "" {
		return nil, nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return nil, fmt.Errorf("%s is a number of dollars", name)
	}
	return &value, nil
}

func runUrSignup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if agent, _ := options.Bool("--agent"); !agent {
		return errors.New("ur signup signs an agent up: ur signup --agent. A person signs up in the app or at ur.io")
	}
	settings := sidecar.DefaultSidecarSettings()
	if cli.serviceUrls != nil {
		if err := cli.serviceUrls(settings); err != nil {
			return err
		}
	}
	if override := cli.getenv("UR_API_URL"); override != "" {
		settings.ApiUrl = override
	}
	if settings.ApiUrl == "" {
		return errors.New("no api url: the host table names none")
	}

	args := &urAgentSignupArgs{ApiUrl: settings.ApiUrl}
	args.NetworkName, _ = options.String("--network")
	args.KeyName, _ = options.String("--key-name")
	var err error
	if args.PaymentCapUsd, err = urOptionalFloat(options, "--payment-cap"); err != nil {
		return err
	}
	if args.SpendCapDayUsd, err = urOptionalFloat(options, "--spend-cap-day"); err != nil {
		return err
	}
	if days, _ := options.String("--expires-days"); days != "" {
		count, err := strconv.Atoi(days)
		if err != nil || count <= 0 {
			return errors.New("--expires-days is a whole number of days")
		}
		expire := time.Now().Add(time.Duration(count) * 24 * time.Hour)
		args.ExpireTime = &expire
	}
	if locations, _ := options.String("--locations"); locations != "" {
		for _, location := range strings.Split(locations, ",") {
			if location = strings.TrimSpace(location); location != "" {
				args.Locations = append(args.Locations, location)
			}
		}
	}
	args.BuySkuId, _ = options.String("--buy")
	if paymentFile, _ := options.String("--payment-file"); paymentFile != "" {
		if args.BuySkuId == "" {
			return errors.New("--payment-file pays for --buy's sku")
		}
		payment, err := os.ReadFile(paymentFile)
		if err != nil {
			return err
		}
		args.Payment = strings.TrimSpace(string(payment))
	}

	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}
	agentDirectory := filepath.Join(stateDirectory, "agent")
	walletPath := filepath.Join(agentDirectory, "wallet.json")
	keyPath := filepath.Join(agentDirectory, "key")
	for _, path := range []string{walletPath, keyPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("this instance has an agent already (%s); use another instance with UR_INSTANCE", path)
		}
	}

	result, err := urAgentSignup(ctx, &http.Client{Timeout: cli.settings.CallTimeout}, args)
	if errors.Is(err, errUrAgentSignupNeedsPayment) {
		// the terms are what an x402 client reads; they hold no secret
		cli.stdout.Write(result.Terms)
		fmt.Fprintln(cli.stdout)
		return err
	}
	if err != nil {
		return err
	}

	wallet, err := json.Marshal(map[string]string{
		"blockchain":     "solana",
		"wallet_address": result.WalletAddress,
		"secret_key":     base64.StdEncoding.EncodeToString(result.WalletSecret),
	})
	if err != nil {
		return err
	}
	if err := urWriteSecretFile(walletPath, wallet); err != nil {
		return err
	}
	if err := urWriteSecretFile(keyPath, []byte(result.ApiKey+"\n")); err != nil {
		return err
	}
	fmt.Fprintf(cli.stdout, "network: %s (%s), agent only: no person needed\n", result.NetworkName, result.NetworkId)
	fmt.Fprintf(cli.stdout, "wallet: %s, its key in %s\n", result.WalletAddress, walletPath)
	fmt.Fprintf(cli.stdout, "agent key: %s, in %s\n", result.ApiKeyId, keyPath)
	if result.Transaction != "" {
		fmt.Fprintf(cli.stdout, "bought %s, settlement %s\n", args.BuySkuId, result.Transaction)
	}
	return nil
}
