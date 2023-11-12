package shared

type CertPair struct {
	_    struct{} `cbor:",toarray"`
	Cert []byte
	Key  []byte
}
