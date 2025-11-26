.PHONY: local deploy
local:
	mkcert -install
	./install_cert lh.xmit.dev
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xingestcert .
	rsync -aP xingestcert x0: && ssh x0 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert x1: && ssh x1 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert x2: && ssh x2 install xingestcert /usr/local/bin/xingestcert
