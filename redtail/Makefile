.PHONY: deploy
deploy: redtail
	GOOS=linux GOARCH=arm64 go build -o redtail .
	rsync -aP redtail xmit0: && ssh xmit0 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
	rsync -aP redtail xmit1: && ssh xmit1 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
	rsync -aP redtail xmit2: && ssh xmit2 'bash -c "install redtail /usr/local/bin/redtail && systemctl restart redtail"'
