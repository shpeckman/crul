// Command tls-client-capture replays bogdanfinn/tls-client profiles against a
// curl_impersonate capture server, so the capture records their fingerprints.
//
//	tls-client-capture list
//	tls-client-capture BASE_URL PROFILE...
//
// Each profile requests BASE_URL+PROFILE twice, on two connections, so the
// capture can tell whether the profile permutes its TLS extensions.
package main

import (
	"fmt"
	"io"
	"os"
	"sort"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "list" {
		names := make([]string, 0, len(profiles.MappedTLSClients))
		for name := range profiles.MappedTLSClients {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Println(name)
		}
		return
	}
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: tls-client-capture list | tls-client-capture BASE_URL PROFILE...")
		os.Exit(2)
	}
	base := os.Args[1]
	for _, name := range os.Args[2:] {
		profile, ok := profiles.MappedTLSClients[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown tls-client profile: %s\n", name)
			os.Exit(1)
		}
		for range 2 {
			if err := fetch(base+name, profile); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
				os.Exit(1)
			}
		}
	}
}

func fetch(url string, profile profiles.ClientProfile) error {
	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(),
		tls_client.WithClientProfile(profile),
		tls_client.WithInsecureSkipVerify(),
		tls_client.WithTimeoutSeconds(30),
		tls_client.WithNotFollowRedirects(),
	)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return err
}
