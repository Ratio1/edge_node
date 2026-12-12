# dAuth issuer placement and node tags

Point dAuth clients at a `DAUTH_MANAGER` instance on `admin_pipeline` on a node registered as a dAuth oracle. Core provisions the mandatory `DAUTH_MANAGER_INST` and preserves additional locally configured admin instances. If you have an additional instance, configure a distinct listening port. An instance on an ordinary pipeline returns a signed configuration error from `/get_auth_data`.

Node tag providers expose metadata in the `EE_NT_*` namespace. The stock provider supplies `EE_NT_IS_KYB`. Use the issuer's configured bootstrap environment or its latest verified dAuth grant to provision stock credentials. Node tags do not configure credentials or replace broker settings.
