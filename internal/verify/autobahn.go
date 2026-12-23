// Copyright (c) typedef int GmbH
// Licensed under Apache-2.0. See third_party/autobahn/LICENSE.
// Go adaptation of the onOpen message definitions from
// https://github.com/crossbario/autobahn-testsuite/tree/9afe7cf359e27cc6bdadc2a3d6926439b215abc9/autobahntestsuite/autobahntestsuite/case
// case6_2_3.py, case6_3_1.py, case6_3_2.py. Original bytes and
// fragmentation retained. RFC verdicts and time limits are local.
package verify

const autobahnRevision = "autobahn-testsuite@9afe7cf359e27cc6bdadc2a3d6926439b215abc9"
const validText = "Hello-\u00b5@\u00df\u00f6\u00e4\u00fc\u00e0\u00e1-UTF-8!!"
const invalidScalar = "\xed\xa0\x80"
const invalidText = "\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5" + invalidScalar + "\x65\x64\x69\x74\x65\x64"

type textCase struct {
	id, payload        string
	fragmented, reject bool
}

var autobahnCases = []textCase{
	{id: "6.2.3", payload: validText, fragmented: true},
	{id: "6.3.1", payload: invalidText, reject: true},
	{id: "6.3.2", payload: invalidText, fragmented: true, reject: true},
}

func (tc textCase) rule() string {
	if tc.reject {
		return rejectInvalidUTF8
	}
	return fragmentReception
}
