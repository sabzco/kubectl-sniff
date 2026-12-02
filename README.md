# kubectl-sniff

Capture a Kubernetes pod's traffic and stream it into Wireshark.

One bash script that uses your own `kubectl`, so every authentication method kubectl supports works,
including `client.authentication.k8s.io/v1` exec plugins.

```sh
kubectl sniff my-pod
kubectl sniff -n prod my-pod -f 'host 10.0.0.1 && port 443'
kubectl sniff my-pod -o trace.pcap
kubectl sniff my-pod -o - | tshark -r -
kubectl sniff my-pod -- -s 96          # extra tcpdump arguments
```

## Install

```sh
install -m 755 kubectl-sniff ~/.local/bin/    # anywhere on PATH
```

Needs bash, kubectl 1.32+ (for `kubectl debug --custom`), a cluster with ephemeral containers (1.25+),
and Wireshark unless you use `-o`.

## How it works

1. If the pod's container can run tcpdump itself (installed, root, `NET_RAW`), it is used and nothing is
   injected. `--inject` and `--no-inject` override this.
2. Otherwise an ephemeral debug container is added with `kubectl debug`. Its image must contain `sh` and
   `tcpdump`; nothing is downloaded at runtime. The default is `nicolaka/netshoot:latest`; set
   `KUBECTL_SNIFF_IMAGE` or use `--image` for your own.
3. tcpdump runs through `kubectl exec`, not as the container's main process, so packets never end up in
   container logs.

The context and namespace are resolved once, so switching context during a capture is harmless.

## What happens when it stops

| Event | tcpdump and the debug container |
|---|---|
| Ctrl+C, or Wireshark closed | Stopped at once over the existing connection; the result is checked and reported |
| Script killed | Stopped within seconds |
| Network lost, laptop suspended | Stop by themselves after `--ttl` seconds without a heartbeat (default 30) |
| Debug container starts after you gave up | Stops by itself `--ttl` seconds after starting |

After Ctrl+C, Wireshark stays open with the captured packets. The command to stop the debug container by
hand is printed before it is injected.

**A stopped debug container cannot be removed from the pod.** Kubernetes has no API for removing ephemeral
containers: the stopped entry stays in the pod spec until the pod is recreated. It runs nothing.

## Permissions

`get pods` and `create pods/exec`, plus `patch pods/ephemeralcontainers` to inject. The debug container
runs as root with `NET_RAW`, so namespaces enforcing the `baseline` or `restricted` Pod Security Standard
reject it.

## Tests

```sh
tests/run.py [IMAGE ...]    # needs Docker; default image debian:stable-slim
```

A stub `kubectl` maps the pod to local containers, so the remote scripts and every shutdown path really run.
The tests remove the containers they label `kubectl-sniff-test`.

## License

MIT
