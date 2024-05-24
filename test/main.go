package main

import (
	"github.com/go-acme/lego/v4/certificate"
	"github.com/xmit-co/xmit.co/certs"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
)

func main() {
	shared.Logger.Info("Starting")
	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		shared.Logger.Fatal("Failed to dial etcd", zap.Error(err))
	}
	shared.Logger.Info("Launching lego")
	legoClient, err := certs.Launch(etcd)
	if err != nil {
		shared.Logger.Fatal("Failed to launch lego", zap.Error(err))
	}
	shared.Logger.Info("Obtaining cert")
	cert, err := legoClient.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{"legotest.xmit.dev"},
		Bundle:  true,
	})
	if err != nil {
		shared.Logger.Fatal("Failed to obtain certificate", zap.Error(err))
	}
	shared.Logger.Info("Certificate obtained", zap.String("cert", string(cert.Certificate)))
}
