.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xmond .
	rsync -aP xmond x0: && ssh x0 'bash -c "install xmond /usr/local/bin/xmond && systemctl restart xmond"'
