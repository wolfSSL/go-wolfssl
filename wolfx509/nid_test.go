/* nid_test.go
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package wolfx509

import (
	"path/filepath"
	"testing"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

func TestNameGetTextByNID(t *testing.T) {
	der := loadPEM(t, filepath.Join(certsDir(t), "server-cert.pem"))
	x := wolfSSL.WolfSSL_X509_load_certificate_buffer(der, len(der),
		wolfSSL.SSL_FILETYPE_ASN1)
	if x == nil {
		t.Fatal("WolfSSL_X509_load_certificate_buffer failed")
	}
	defer wolfSSL.WolfSSL_X509_free(x)

	subj := wolfSSL.WolfSSL_X509_get_subject_name(x)
	if subj == nil {
		t.Fatal("WolfSSL_X509_get_subject_name returned nil")
	}

	tests := []struct {
		name string
		nid  int
		want string
	}{
		{"commonName", wolfSSL.NID_commonName, "www.wolfssl.com"},
		{"countryName", wolfSSL.NID_countryName, "US"},
		{"organizationName", wolfSSL.NID_organizationName, "wolfSSL"},
		{"organizationalUnitName", wolfSSL.NID_organizationalUnitName, "Support"},
	}
	for _, tc := range tests {
		got := wolfSSL.WolfSSL_X509_NAME_get_text_by_NID(subj, tc.nid)
		if got != tc.want {
			t.Errorf("NID_%s (%d): got %q, want %q", tc.name, tc.nid, got, tc.want)
		}
	}
}
