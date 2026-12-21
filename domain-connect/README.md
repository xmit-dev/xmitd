# Domain Connect for xmit sites

The DNS provider asks the domain owner to approve changes in its own interface.
xmit never needs their DNS credentials. Keep manual setup available for
unsupported providers and domains with incompatible records. A redirect back
to xmit does not establish ownership. DNS propagation can take time after approval.

[xmit.co.hosting.json](xmit.co.hosting.json) handles subdomains. The `host`
parameter is relative to the authoritative zone. For team 42 and
`blog.example.com`, the `site` and `www` groups point `blog` and `www.blog` at
`42.xmit.co`. If the first label is already `www`, xmit requests only `site`.
Leave the CNAME visible in DNS so xmit can verify ownership.

[xmit.co.apex.json](xmit.co.apex.json) requires a DNS provider that converts a
root CNAME to an alias. [Cloudflare](https://developers.cloudflare.com/dns/reference/domain-connect/)
flattens the CNAME. [Vercel](https://vercel.com/docs/domains/domain-connect)
converts it to an ALIAS. For team 42 the `site` and `www` groups point the
apex and `www` to `42.xmit.co`. The `verify` group adds the apex TXT record
`xmit=42` so xmit can identify the team when the CNAME is hidden.

xmit omits both `host` and `groupId` to apply all three groups at the root.
The schema requires `hostRequired` for a CNAME at `@`. Cloudflare ignores that
flag. Confirm during onboarding that the provider accepts the hostless request
and preserves unrelated TXT records. Resolve conflicting `xmit=` values first,
as Cloudflare ignores TXT prefix matching.

[xmit.co.wildcard.json](xmit.co.wildcard.json) is a separate opt-in for
multiple sites on the same team. It changes only the wildcard CNAME. With
`domain=example.com` and `wildcardTeam=42`, omitting `host` creates
`*.example.com CNAME 42.xmit.co.` and setting `host=blog` creates
`*.blog.example.com CNAME 42.xmit.co.`. The wildcard label is fixed in the
template. The signed query has its own team parameter so an ordinary site
request cannot be used to configure a wildcard.

The DNS guide requests this service only when the user expands the wildcard
instructions. Pass the parent name as `domain` and set `wildcard=true` on
the setup lookup and connect request. Leave the CNAME visible in DNS. The
wildcard may replace a previous wildcard at that name. Exact records and
delegations can take precedence. Check each concrete site and its `www`
alias before publishing. The wildcard does not create sites or certificates.

## Configure signing and DNS

1. Provision a dedicated RSA key of at least 2048 bits. Keep the private key in
   a secret store outside the repository. Set `XMIT_DOMAIN_CONNECT_KEY` on
   the web service to the path of its unencrypted PKCS#8 or PKCS#1 PEM file.
2. On each authoritative xmitd DNS service, set `XMIT_DOMAIN_CONNECT_PUBLIC_KEY`
   to the path of the matching public key in SubjectPublicKeyInfo PEM format
   (`openssl pkey -in private.pem -pubout -out public.pem`). DNS only needs
   the public key. If a process has the private key, it can derive the public
   key automatically. If both files are configured, their keys must match.
3. Restart the affected services whenever these files or settings change.
   Each process loads its keys once on first use. Missing or invalid signing
   configuration disables signed links.
4. Verify `dig +short TXT _dck1.domainconnect.xmit.co` against each authoritative
   nameserver. The response should contain numbered `p=1,a=RS256,d=…` fragments.
   Concatenate the `d` fields in numerical order and compare them with the
   base64-encoded DER public key. Wait for the matching records to resolve
   publicly before enabling a provider.

## Onboard each template

1. Follow the [template repository checklist](https://github.com/Domain-Connect/Templates#submitting-a-pull-request).
   Run `dc-template-linter -merge-or-fail`, `dc-template-linter -tolerate warn`
   and `dc-template-linter -cloudflare -tolerate warn` with each filename. Use the
   [Online Editor](https://domainconnect.paulonet.eu/dc/free/templateedit)
   to check the file and test team 42 on `example.com`. Test `blog` with
   both groups and `www` with `site` only for the subdomain template. For the
   apex template, test each group individually with `host=blog`. The
   generic editor requires a host and rejects an unflattened CNAME and TXT
   at the same name. Attach the editor's Markdown links to the template pull
   request and explain that separate tests cover only the record expansions.
   For wildcard hosting, test `wildcardTeam=42` with no host, `host=blog`
   and `host=branch.blog`. Expect one CNAME in each case.
2. After merge, [request onboarding](https://www.domainconnect.org/dns-providers/)
   separately at each DNS provider. For [Cloudflare](https://developers.cloudflare.com/dns/reference/domain-connect/),
   supply the merged template URL, `_dck1.domainconnect.xmit.co`, the
   [SVG logo](https://xmit.co/favicon.svg) and a **DNS only** proxy default.
   Cloudflare can restrict the first rollout to a test account. For
   [Vercel](https://vercel.com/docs/domains/domain-connect#onboard-your-template-with-vercel),
   include the template links and a short video showing the in-product flow.
3. Check each service independently. The provider must advertise
   `xmit.co/hosting` for a subdomain, `xmit.co/apex` for a root alias or
   `xmit.co/wildcard` for a wildcard. Test approval and cancellation in a
   disposable zone. Test the combined apex flow and check that the apex resolves,
   the `www` CNAME is visible, the ownership TXT matches, and existing MX and
   unrelated TXT records survive. Verify xmit's ownership check before rolling
   out to users. For later changes, increment `version` and repeat the checks.
