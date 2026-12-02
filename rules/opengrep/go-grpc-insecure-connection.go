//go:build ignore

// Annotated test file for go-grpc-insecure-connection. Deliberately vulnerable: do not run.
package sample

import (
	"context"
	"crypto/tls"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

func dialPayments(addr string) (*grpc.ClientConn, error) {
	// ruleid: go-grpc-insecure-connection
	return grpc.Dial(addr, grpc.WithInsecure())
}

func newClient(target string) (*grpc.ClientConn, error) {
	// ruleid: go-grpc-insecure-connection
	return grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

func dialOpts(ctx context.Context) (*grpc.ClientConn, error) {
	opts := []grpc.DialOption{
		// ruleid: go-grpc-insecure-connection
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	}
	return grpc.DialContext(ctx, "orders.internal.example.com:443", opts...)
}

func dialTLS(target string) (*grpc.ClientConn, error) {
	creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	// ok: go-grpc-insecure-connection
	return grpc.NewClient(target, grpc.WithTransportCredentials(creds))
}

func dialLoopback() (*grpc.ClientConn, error) {
	// A loopback target never leaves the host.
	// ok: go-grpc-insecure-connection
	return grpc.NewClient("localhost:50051", grpc.WithTransportCredentials(insecure.NewCredentials()))
}

func dialSocket() (*grpc.ClientConn, error) {
	// ok: go-grpc-insecure-connection
	return grpc.Dial("unix:///var/run/agent.sock", grpc.WithInsecure())
}

func dialConfigurable(target string, useTLS bool) (*grpc.ClientConn, error) {
	var opts []grpc.DialOption
	if useTLS {
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})))
	} else {
		// Plaintext is an explicit opt-out next to a TLS default.
		// ok: go-grpc-insecure-connection
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	return grpc.NewClient(target, opts...)
}

func credsChoice(plaintext bool) credentials.TransportCredentials {
	// Choosing the credentials object alone is not reported; only passing it to a dial option is.
	// ok: go-grpc-insecure-connection
	creds := insecure.NewCredentials()
	return creds
}
