# Security policy

## Report a security issue privately

Use [GitHub private vulnerability reporting](https://github.com/SuppieRK/rfc-tests/security/advisories/new) for security issues in the validator, its published images or its build process. Keep details out of public issues and pull requests.

Include the affected release or image digest, the component involved and the impact you observed. Remove credentials, private keys, internal hostnames and personal data from any examples.

If the problem belongs to the server under test, contact that project's maintainers through their security channel. For an incorrect RFC verdict without a security impact, [open a public issue](https://github.com/SuppieRK/rfc-tests/issues/new/choose).

## Run the validator safely

Use an isolated network and a disposable server that you control. Keep the test routes private. The validator sends malformed requests as part of its conformance checks. See the [server image checklist](README.md#server-image-checklist).
