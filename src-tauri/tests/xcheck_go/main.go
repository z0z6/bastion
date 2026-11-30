package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
	falg "github.com/algorandfoundation/falcon-signatures/algorand"
	"github.com/algorandfoundation/falcon-signatures/falcongo"
	fmn "github.com/algorandfoundation/falcon-signatures/mnemonic"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func sp() types.SuggestedParams {
	gh, _ := base64.StdEncoding.DecodeString("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=")
	return types.SuggestedParams{Fee: 0, GenesisID: "mainnet-v1.0", GenesisHash: gh, FirstRoundValid: 50000000, LastRoundValid: 50001000, FlatFee: true, MinFee: 1000}
}

var dummyProg = []byte{0x03, 0x31, 0x20, 0x32, 0x03, 0x12}

func group(main types.Transaction) []types.Transaction {
	main.Fee = 4000
	txns := []types.Transaction{main}
	dl := crypto.LogicSigAccount{Lsig: types.LogicSig{Logic: dummyProg}}
	da, _ := dl.Address()
	for i := 0; i < 3; i++ {
		p := sp()
		d, err := transaction.MakePaymentTxn(da.String(), da.String(), 0, []byte{byte(i)}, "", p)
		must(err)
		txns = append(txns, d)
	}
	gid, err := crypto.ComputeGroupID(txns)
	must(err)
	for i := range txns {
		txns[i].Group = gid
	}
	return txns
}

func signFalconGroup(kp falcongo.KeyPair, txns []types.Transaction, sgnr *types.Address) []byte {
	lsig, err := falg.DerivePQLogicSig(kp.PublicKey)
	must(err)
	sig, err := kp.Sign(crypto.TransactionID(txns[0]))
	must(err)
	lsig.Lsig.Args = [][]byte{sig}
	var out []byte
	if sgnr != nil {
		stx := types.SignedTxn{Lsig: lsig.Lsig, Txn: txns[0], AuthAddr: *sgnr}
		out = append(out, msgpackEncode(stx)...)
	} else {
		_, b, err := crypto.SignLogicSigTransaction(lsig.Lsig, txns[0])
		must(err)
		out = append(out, b...)
	}
	for _, d := range txns[1:] {
		_, b, err := crypto.SignLogicSigTransaction(types.LogicSig{Logic: dummyProg}, d)
		must(err)
		out = append(out, b...)
	}
	return out
}

func main() {
	res := map[string]string{}
	// --- Falcon z frazy 24 słów (entropia 0x11 * 32)
	ent := make([]byte, 32)
	for i := range ent {
		ent[i] = 0x11
	}
	words, err := fmn.EntropyToMnemonic(ent)
	must(err)
	seed, err := fmn.SeedFromMnemonic(words, "")
	must(err)
	kp, err := falcongo.GenerateKeyPair(seed[:])
	must(err)
	lsig, err := falg.DerivePQLogicSig(kp.PublicKey)
	must(err)
	la, _ := lsig.Address()
	res["falcon_words"] = fmt.Sprint(words)
	res["falcon_address"] = la.String()

	rcv := "U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY"
	pay, err := transaction.MakePaymentTxn(la.String(), rcv, 1234567, nil, "", sp())
	must(err)
	g := group(pay)
	res["falcon_pay_txid"] = crypto.GetTxID(g[0])
	res["falcon_pay_signed"] = hex.EncodeToString(signFalconGroup(kp, g, nil))

	opt, err := transaction.MakeAssetTransferTxn(la.String(), la.String(), 0, nil, sp(), "", 31566704)
	must(err)
	g2 := group(opt)
	res["falcon_optin_signed"] = hex.EncodeToString(signFalconGroup(kp, g2, nil))

	// --- Ed25519 (seed 0x22*32)
	edSeed := make([]byte, 32)
	for i := range edSeed {
		edSeed[i] = 0x22
	}
	m, err := mnemonic.FromPrivateKey(append(append([]byte{}, edSeed...), mustPk(edSeed)...))
	must(err)
	acct, err := crypto.AccountFromPrivateKey(mustSk(edSeed))
	must(err)
	res["ed_words"] = m
	res["ed_address"] = acct.Address.String()
	p := sp()
	p.Fee = 1000
	edPay, err := transaction.MakePaymentTxn(acct.Address.String(), rcv, 5000000, nil, "", p)
	must(err)
	_, b, err := crypto.SignTransaction(acct.PrivateKey, edPay)
	must(err)
	res["ed_pay_signed"] = hex.EncodeToString(b)
	// rekey do adresu Falcon
	rk, err := transaction.MakePaymentTxn(acct.Address.String(), acct.Address.String(), 0, nil, "", p)
	must(err)
	rk.RekeyTo = la
	_, b, err = crypto.SignTransaction(acct.PrivateKey, rk)
	must(err)
	res["ed_rekey_signed"] = hex.EncodeToString(b)
	// wydatek z konta przekluczonego, podpis Falcon + sgnr
	rp, err := transaction.MakePaymentTxn(acct.Address.String(), rcv, 777, nil, "", sp())
	must(err)
	g3 := group(rp)
	res["rekeyed_pay_signed"] = hex.EncodeToString(signFalconGroup(kp, g3, &la))

	j, _ := json.MarshalIndent(res, "", " ")
	os.WriteFile("/tmp/go_vectors.json", j, 0644)
	fmt.Println("ok")
}
