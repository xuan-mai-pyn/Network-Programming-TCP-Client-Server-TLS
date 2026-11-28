# Network Programming - TCP Client-Server with TLS 1.3

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [System Architecture](#system-architecture)
- [Project Structure](#project-structure)
- [Technologies Used](#technologies-used)
- [Requirements](#requirements)
- [Installation and Setup](#installation-and-setup)
- [TLS Certificate Generation](#tls-certificate-generation)
- [Configuration](#configuration)
- [How to Run](#how-to-run)
- [Example Execution](#example-execution)
- [TLS 1.3 Security](#tls-13-security)
- [Testing](#testing)
- [Security Notes](#security-notes)
- [Author](#author)

## Overview

This project demonstrates a TCP client-server application in Python. The client
sends integers one at a time to the server over a TLS 1.3 connection. The server
adds the non-zero even integers, stops reading when it receives `0`, and sends
the sum back to the client.

## Features

- TCP socket communication between a client and a server.
- Sends integer values from the client as newline-delimited UTF-8 messages.
- Receives, parses, and processes each message on the server.
- Calculates the sum of non-zero even integers, including negative values.
- Returns the sum to the client after receiving the termination value `0`.
- Uses TLS 1.3 for encrypted communication in both directions.
- Verifies the server certificate and the requested hostname or IP address.

## System Architecture

The server accepts TCP connections and upgrades each connection to TLS before
processing application data. Each connected client is handled in its own
thread. TCP is a byte stream, so the shared `LineReader` buffers received bytes
and separates messages at newline characters.

```mermaid
flowchart LR
    C[Client] -->|Integers over TLS 1.3| S[Server]
    S -->|Parse integers and sum non-zero evens| P[Processing]
    P -->|SUM total over TLS 1.3| C
```

The application protocol is:

| Direction | Message |
|---|---|
| Client to server | `<integer>\n` |
| Server to client, invalid raw input | `ERR <reason>\n` |
| Server to client, after receiving `0` | `SUM <total>\n` |

The client application validates interactive input before sending it. A
non-integer entered at the client is rejected locally and is not sent.

## Project Structure

```text
Network-Programming-TCP-Client-Server-TLS/
├── README.md
├── client.py
├── common.py
├── config.json
├── cert.pem
├── generate_cert.py
├── server.py
├── test_all.py
└── .gitignore
```

- `client.py` — connects to the server, verifies its certificate, sends
  integers, and displays the returned sum.
- `server.py` — listens for TCP connections, negotiates TLS 1.3, processes
  integer messages, and returns the sum.
- `common.py` — shared newline-delimited socket helpers, configuration loading,
  path resolution, and the even-sum helper.
- `config.json` — default host, port, certificate, and private-key paths.
- `cert.pem` — self-signed server certificate trusted by the client when
  configured as its CA file.
- `generate_cert.py` — creates a self-signed certificate and corresponding
  private key.
- `test_all.py` — automated functional and TLS tests.
- `.gitignore` — excludes `key.pem` and other local/generated files.

`key.pem` is created locally by `generate_cert.py`; it is not included in the
repository.

## Technologies Used

- Python TCP sockets (`socket`, `SOCK_STREAM`).
- Python's `ssl` module for TLS 1.3.
- Python threads (`threading`) for handling clients.
- UTF-8, newline-delimited application messages.
- `cryptography` for certificate creation when installed; otherwise,
  `generate_cert.py` can use the system `openssl` command.

## Requirements

- Python 3.7 or later, built with TLS 1.3 support in OpenSSL.
- No third-party package is needed to run the client or server.
- `cryptography` is required to run `test_all.py`. It is also the preferred
  certificate-generation backend; `generate_cert.py` falls back to `openssl`
  if it is unavailable.

Install `cryptography` when needed:

```bash
python -m pip install cryptography
```

The test suite was verified with Python 3.13.7 and OpenSSL 3.0.16.

## Installation and Setup

Clone the repository and enter its directory:

```bash
git clone https://github.com/xuan-mai-pyn/Network-Programming-TCP-Client-Server-TLS.git
cd Network-Programming-TCP-Client-Server-TLS
```

Generate a local server certificate and private key as described in
[TLS Certificate Generation](#tls-certificate-generation) before starting the
server. No private key needs to be downloaded from the repository.

## TLS Certificate Generation

Generate a self-signed certificate for local use:

```bash
python generate_cert.py
```

By default, the generated certificate includes `localhost` and `127.0.0.1` in
its Subject Alternative Name (SAN). Pass extra IP addresses and/or DNS names
when clients will connect using another server address:

```bash
python generate_cert.py 192.168.1.10 my-pc
```

The script writes both files into the project directory:

- `cert.pem` — the server certificate. The client loads this file as its trust
  anchor and verifies the server name or IP against the certificate SAN.
- `key.pem` — the server's private key, generated without a passphrase by this
  development script. Keep it private and do not upload it to GitHub.

The generated certificate is self-signed and valid for 365 days. Regenerating
it replaces the current certificate and key; clients must trust the matching
new certificate.

## Configuration

The current `config.json` contains:

```json
{
  "host": "127.0.0.1",
  "port": 5000,
  "certfile": "cert.pem",
  "keyfile": "key.pem"
}
```

| Field | Purpose |
|---|---|
| `host` | Server bind address and the client's default server address. The default is loopback, `127.0.0.1`. |
| `port` | Server listening port and the client's default destination port. |
| `certfile` | Server certificate path; also the client trust file by default. |
| `keyfile` | Server private-key path. |

Relative file paths are resolved from the directory containing the Python
files, not from the shell's current directory. Command-line options can
override the relevant configuration values.

## How to Run

First, generate the certificate and key if they do not already exist:

```bash
python generate_cert.py
```

Open two terminals in the project directory. Start the server in the first:

```bash
python server.py
```

Then start the client in the second:

```bash
python client.py
```

Both programs use the values in `config.json` by default. Their supported
options are:

```text
python server.py [--host IP] [--port PORT] [--cert PATH] [--key PATH] [--once]
python client.py [--host IP_SERVER] [--port PORT] [--cafile PATH]
```

`--once` makes the server handle one client and then exit; it is intended for
testing. To accept connections from other devices on the server's network,
bind to all interfaces and connect from the client using an address included
in the certificate SAN:

```bash
python server.py --host 0.0.0.0 --port 5000
python client.py --host 192.168.1.10 --port 5000
```

For that example, generate a matching certificate first with
`python generate_cert.py 192.168.1.10`. The client still uses `cert.pem` as its
trust file by default; `--cafile` can select a different certificate file.

## Example Execution

Enter one integer per prompt:

```text
Client input:
1
2
3
4
5
0

Expected result:
6
```

The server adds `2` and `4`. The value `0` terminates input and is not included
in the sum.

## TLS 1.3 Security

- Both client and server restrict their TLS contexts to TLS 1.3; TLS 1.2
  connections are rejected.
- TLS encrypts application data in both directions while it travels between
  the client and server.
- The client requires certificate verification and hostname/IP checking. It
  loads the configured certificate file and checks that the connection
  address matches the certificate SAN.
- The server terminates TLS and decrypts the incoming integers so it can
  process them. This is transport encryption, not end-to-end encryption (E2EE)
  in the strict sense: the server can read the application data.
- The programs log the negotiated TLS version and cipher suite. In the
  verified run, the cipher suite was
  `TLS_AES_256_GCM_SHA384 (256 bit)`; the negotiated suite depends on the
  Python/OpenSSL environment.

## Testing

`test_all.py` starts local server processes and exercises the client, TLS
verification, and protocol handling. Generate `cert.pem` and `key.pem` first,
then run:

```bash
python -m pip install cryptography
python generate_cert.py
python test_all.py
```

The five required sum cases were verified as part of a complete run in an
isolated copy of the project, where a fresh certificate and key were generated.
All 14 test cases passed in that run.

| Input | Expected Output |
|---|---:|
| `1, 2, 3, 4, 5, 0` | `6` |
| `2, 4, 6, 8, 0` | `20` |
| `1, 3, 5, 7, 0` | `0` |
| `-2, -4, 3, 5, 0` | `-6` |
| `0` | `0` |

The additional cases in `test_all.py` cover an unavailable server, invalid
interactive input, an abrupt client disconnect, fragmented/coalesced TCP
messages, large and negative integers, an untrusted certificate, plaintext
sent to a TLS server, encrypted traffic observed through a proxy, and rejection
of TLS 1.2.

## Security Notes

- Do not commit or share `key.pem`; it is the server's private key.
- Do not disable certificate or hostname verification.
- Do not put credentials, private keys, or other sensitive information in the
  repository.
- The self-signed certificate is intended for this project and local testing;
  it does not by itself establish identity through a public certificate
  authority.

## Author

Not specified.
