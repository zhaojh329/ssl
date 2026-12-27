# Usage

Add ssl subdirectory in your repo.

```
git submodule add https://github.com/zhaojh329/ssl.git
```

Add these code in `the CMakeLists.txt` of your repo.
```
add_subdirectory(ssl)

if(SSL_SUPPORT)
    target_link_libraries(xx PRIVATE ${SSL_TARGET})
endif()
```

Include `ssl.h` in your source code.
```
 #ifdef SSL_SUPPORT
 #include "ssl/ssl.h"
 #endif
```

# Peer verification

Configure the CA files and peer verification mode before creating any
sessions. `ssl_load_ca_cert_file()` adds trusted certificates and preserves
the current verification mode. It can be called before or after
`ssl_set_require_validation()`.

Mbed TLS servers that previously relied on loading a CA file to request
client certificates must now call `ssl_set_require_validation(ctx, true)`
explicitly. Mbed TLS uses optional verification, so applications requiring
a valid peer certificate must also handle verification errors reported
through the handshake callback and reject the connection.

# CMake variables
```
// SSL support
SSL_SUPPORT:BOOL

// Force select MbedTLS(PolarSSL)
USE_MBEDTLS:BOOL

// Force select OpenSSL
USE_OPENSSL:BOOL

// Force select WolfSSL(CyaSSL)
USE_WOLFSSL:BOOL
```

# Tests
`tests/CMakeLists.txt` builds the library as a subdirectory, as projects
using it do, together with the examples and the tests. Select the backend
with the variables above:
```
cmake -S tests -B build -DUSE_MBEDTLS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

`tests/loopback.c` runs a client and a server of the same backend over a
non-blocking socket pair: handshakes, data in both directions, writes larger
than a TLS record, peer verification and server names, and cipher lists.
CI runs the tests with each backend on Ubuntu 24.04 and the Ubuntu
development release, with AddressSanitizer and UndefinedBehaviorSanitizer.
It also runs them with the LTS releases of Mbed TLS (3.6 and 4.1) and the
latest one, built from source.
