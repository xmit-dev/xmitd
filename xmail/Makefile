.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 go build -o xmail .
	rsync -aP xmail xit: && ssh xit 'install xmail /usr/local/bin/xmail'
