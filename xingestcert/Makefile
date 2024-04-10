.PHONY: local deploy
local:
	mkcert -install
	mkcert lh.xmit.dev
	XMIT_ETCD=http://lh.xmit.dev:2379 go run . lh.xmit.dev lh.xmit.dev.pem lh.xmit.dev-key.pem
deploy:
	GOOS=linux GOARCH=arm64 go build -o xingestcert .
	rsync -aP xingestcert x0: && ssh x0 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert x1: && ssh x1 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert x2: && ssh x2 install xingestcert /usr/local/bin/xingestcert
