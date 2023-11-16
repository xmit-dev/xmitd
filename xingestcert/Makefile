.PHONY: deploy
deploy: xingestcert
	GOOS=linux GOARCH=arm64 go build -o xingestcert .
	rsync -aP xingestcert xmit0: && ssh xmit0 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert xmit1: && ssh xmit1 install xingestcert /usr/local/bin/xingestcert
	rsync -aP xingestcert xmit2: && ssh xmit2 install xingestcert /usr/local/bin/xingestcert
