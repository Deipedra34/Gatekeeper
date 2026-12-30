package keyscli

import (
	"io"
	"net/http"
)

func rotate(args []string, out, errOut io.Writer) error {
	fs, c := newFlags("rotate", errOut)
	grace := fs.String("grace", "", "how long the old secret keeps working, e.g. 1h; 0s ends it now (default rotation_grace)")
	rest, err := parse(fs, args, "<key id>")
	if err != nil {
		return err
	}
	if err := checkID(rest[0]); err != nil {
		return err
	}
	body := map[string]string{}
	if *grace != "" {
		body["grace_period"] = *grace
	}
	var k issued
	if err := c.call(http.MethodPost, "/admin/v1/keys/"+rest[0]+"/rotate", body, &k); err != nil {
		return err
	}
	return printIssued(k, out, errOut)
}
