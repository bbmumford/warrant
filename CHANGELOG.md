# Changelog

## [0.2.0](https://github.com/bbmumford/warrant/compare/v0.1.0...v0.2.0) (2026-12-03)


### Features

* the partition-id grammar is its own package, partitionid, which Authorize binds a principal's partition by ([5fbc100](https://github.com/bbmumford/warrant/commit/5fbc100936fe5983cca4f16e332a6117a850a06d))


### Bug Fixes

* a capability whose realm begins with a dash is refused ([9209e50](https://github.com/bbmumford/warrant/commit/9209e501707caa5de4f3a42d9d7302373d0835e5))
* a stored deny the capability grammar cannot read is widened, never dropped ([0edfe38](https://github.com/bbmumford/warrant/commit/0edfe3850792a58a1ce3dc8706bf9db8e2335ea8))
* Authorize denies a request whose context has ended before it spends the nonce ([9b4cf6e](https://github.com/bbmumford/warrant/commit/9b4cf6e0a44cdc5effe72d4a409bd7c8e6144bbb))
* go.mod requires loom v0.1.0 with no local replace, and Go 1.27.4 ([1117af0](https://github.com/bbmumford/warrant/commit/1117af0a964c898904d8117d9fc1cf5db7cf936a))
* one subject's nonces cannot fill the replay store and refuse everyone ([6787be9](https://github.com/bbmumford/warrant/commit/6787be9c12592009d2002e6813673d8d95f2b78d))
