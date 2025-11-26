.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o redtail .
	rsync -aP redtail x0: && ssh x0 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
	rsync -aP redtail x1: && ssh x1 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
	rsync -aP redtail x2: && ssh x2 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
