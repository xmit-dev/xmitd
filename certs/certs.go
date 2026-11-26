package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"github.com/xmit-co/xmitd/model"
	etcdc "go.etcd.io/etcd/client/v3"
	"os"
)

type User struct {
	Registration *registration.Resource
	Key          crypto.PrivateKey
}

func (u User) GetEmail() string {
	return "certs@xmit.dev"
}

func (u User) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u User) GetPrivateKey() crypto.PrivateKey {
	return u.Key
}

type EtcdProvider struct {
	Client *etcdc.Client
}

func (e *EtcdProvider) Present(domain, token, keyAuth string) error {
	_, err := e.Client.Put(context.Background(), "/A/"+domain+"/"+token, keyAuth)
	return err
}

func (e *EtcdProvider) CleanUp(domain, token, _ string) error {
	_, err := e.Client.Delete(context.Background(), "/A/"+domain+"/"+token)
	return err
}

func Launch(etcd *etcdc.Client) (*lego.Client, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("could not get hostname: %v", err)
	}
	legos, _, err := model.GetLegos(context.Background(), etcd, hostname)
	if err != nil {
		return nil, fmt.Errorf("could not get legos: %v", err)
	}
	var privateKey *ecdsa.PrivateKey
	if legos != nil {
		privateKey, err = x509.ParseECPrivateKey(legos.Key)
	} else {
		privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	user := User{
		Key: privateKey,
	}

	cfg := lego.NewConfig(user)
	if endpoint := os.Getenv("XMIT_ACME_URL"); endpoint != "" {
		cfg.CADirURL = endpoint
	}
	cfg.Certificate.KeyType = certcrypto.EC384

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, err
	}

	err = client.Challenge.SetHTTP01Provider(&EtcdProvider{Client: etcd})
	if err != nil {
		return nil, err
	}

	var reg *registration.Resource
	if legos != nil {
		reg, err = client.Registration.ResolveAccountByKey()
		if err != nil {
			return nil, fmt.Errorf("could not resolve account by key: %v", err)
		}
	} else {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("could not register ACME client: %v", err)
		}
		kb, err := x509.MarshalECPrivateKey(privateKey)
		if err != nil {
			return nil, fmt.Errorf("could not marshal key: %v", err)
		}
		if err := model.CreateLegos(context.Background(), etcd, hostname, &model.Legos{
			Key: kb,
		}); err != nil {
			return nil, fmt.Errorf("could not create legos: %v", err)
		}
	}

	user.Registration = reg

	return client, nil
}
