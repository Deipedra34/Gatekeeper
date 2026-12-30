package keyscli

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"gatekeeper/internal/apikeys"
)

func revoke(args []string, out, errOut io.Writer) error {
	fs, c := newFlags("revoke", errOut)
	rest, err := parse(fs, args, "<key id>")
	if err != nil {
		return err
	}
	if err := checkID(rest[0]); err != nil {
		return err
	}
	var k apikeys.PublicKey
	if err := c.call(http.MethodPost, "/admin/v1/keys/"+rest[0]+"/revoke", nil, &k); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "key %s is %s\n", k.ID, k.Status)
	return err
}

// checkID keeps anything but an id, such as a full key, out of the URL.
func checkID(id string) error {
	if !apikeys.ValidID(id) {
		return errors.New("name the key by its id: the 12 hex characters in the middle of it, as in gatekeeper keys list")
	}
	return nil
}
