package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/alserok/lightrail/internal/config"
	fileprovider "github.com/alserok/lightrail/internal/providers/secrets/file"
	"github.com/alserok/lightrail/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "config":
		configValidate()
	case "seal":
		seal()
	case "version", "--version":
		fmt.Printf("lightrail %s\n", version.Version)
	default:
		usage()
		os.Exit(2)
	}
}

func configValidate() {
	if len(os.Args) < 4 || os.Args[2] != "validate" {
		usage()
		os.Exit(2)
	}

	flags := flag.NewFlagSet("config validate", flag.ExitOnError)
	path := flags.String("config", "", "path to the configuration file")
	if err := flags.Parse(os.Args[3:]); err != nil {
		os.Exit(2)
	}
	if *path == "" {
		usage()
		os.Exit(2)
	}

	if _, err := config.Load(*path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("configuration is valid")
}

// seal reads plaintext secrets from stdin as a JSON object
// {"name":"value",...} and writes encrypted secrets to stdout in the
// format {"name":"base64(nonce||ciphertext)",...}.
// The encryption key comes from --key-env or --key-file.
func seal() {
	flags := flag.NewFlagSet("seal", flag.ExitOnError)
	keyEnv := flags.String("key-env", "", "environment variable containing the encryption key")
	keyFile := flags.String("key-file", "", "path to a file containing the encryption key")
	output := flags.String("output", "", "output file path (default: stdout)")
	if err := flags.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}

	plaintext, err := readPlaintext(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	encrypted, err := fileprovider.Seal(plaintext, *keyEnv, *keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if *output != "" {
		if err := os.WriteFile(*output, encrypted, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	fmt.Print(string(encrypted))
}

func readPlaintext(in *os.File) (map[string]string, error) {
	data, err := ioReadAll(in)
	if err != nil {
		return nil, err
	}
	var plaintext map[string]string
	if err := json.Unmarshal(data, &plaintext); err != nil {
		return nil, fmt.Errorf("parse plaintext JSON: %w", err)
	}
	return plaintext, nil
}

func ioReadAll(in *os.File) ([]byte, error) {
	var result []byte
	buf := make([]byte, 64*1024)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			result = append(result, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return result, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: lightrail config validate --config <path>")
	fmt.Fprintln(os.Stderr, "       lightrail seal --key-env <ENV> [--output <file>] < plaintext.json")
	fmt.Fprintln(os.Stderr, "       lightrail version")
}
