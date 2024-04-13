package main

import (
	"context"
	"fmt"
	"github.com/likexian/doh-go/dns"
	"strconv"
	"strings"
)

func (s server) findTeamID(ctx context.Context, domain string) (uint64, error) {
	parts := strings.Split(domain, ".")
	for i := 0; i < len(parts)-1; i++ {
		suffix := strings.Join(parts[i:], ".")
		cname, err := s.solver.Query(ctx, dns.Domain(suffix), dns.TypeCNAME)
		if err == nil {
			for _, rec := range cname.Answer {
				data := rec.Data
				if strings.HasSuffix(data, ".xmit.co.") {
					teamID, err := strconv.ParseUint(strings.TrimSuffix(data, ".xmit.co."), 10, 64)
					if err == nil {
						return teamID, nil
					}
				}
			}
		}
		txt, err := s.solver.Query(ctx, dns.Domain(suffix), dns.TypeTXT)
		if err == nil {
			for _, rec := range txt.Answer {
				data := strings.Trim(rec.Data, `"`)
				if strings.HasPrefix(data, "xmit=") {
					teamID, err := strconv.ParseUint(strings.TrimPrefix(data, "xmit="), 10, 64)
					if err != nil {
						return 0, fmt.Errorf("could not parse team ID %s in %s TXT: %v", data, suffix, err)
					}
					return teamID, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("could not find a team for %s in DNS, please see https://xmit.co/docs", domain)
}
