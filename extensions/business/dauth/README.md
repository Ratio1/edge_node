# dAuth issuer placement and node tags

Point dAuth clients at a `DAUTH_MANAGER` instance on `admin_pipeline` on a node registered as a dAuth oracle. Core provisions the mandatory `DAUTH_MANAGER_INST` and preserves additional locally configured admin instances. If you have an additional instance, configure a distinct listening port. An instance on an ordinary pipeline returns a signed configuration error from `/get_auth_data`.

The stock node-tag provider supplies `EE_NT_IS_KYB`. Custom node tags may carry additional `EE_*` operating metadata. Stock credential values, broker identity and broker trust settings come from issuer configuration and verified grants. A custom provider may explicitly leave `EE_GITVER` blank to withhold the optional Git token from that node.
