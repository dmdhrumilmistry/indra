# Docker, Kubernetes and Helm

> **In short:** run the indra console on a server instead of your own computer. Agents then work on the machines
> you [add to it](machines.md).
>
> **Try it:** `docker run --rm -p 127.0.0.1:7878:7878 -v indra:/data ghcr.io/dmdhrumilmistry/indra`

The image is `ghcr.io/dmdhrumilmistry/indra`, for Intel and ARM. It has the indra program, `git`, `ssh` and
`curl`. It does **not** have an AI agent in it: [add machines that do](#where-do-the-agents-run), or
[build an image with one](#an-agent-in-the-image).

## Docker

```bash
export INDRA_TOKEN=$(openssl rand -hex 24)
docker run -d --name indra --restart unless-stopped \
  -p 127.0.0.1:7878:7878 -v indra:/data -e INDRA_TOKEN \
  ghcr.io/dmdhrumilmistry/indra:0.25.0
echo "http://127.0.0.1:7878/?token=$INDRA_TOKEN"
```

Open the address from the last line.

- **The token is the password.** Keep it. Without `INDRA_TOKEN`, indra makes a new one at every start and
  prints it: see `docker logs indra`. One you set yourself is never printed there.
- **`/data` holds everything indra keeps**: settings, the database, secrets. Keep it on a volume.
- **`/work` is where projects go.** To see your own project in the console, add `-v "$PWD:/work"`. If its
  files are not yours to write in the container, add `--user "$(id -u):$(id -g)"` and a folder of yours for
  `/data`.

`-p 127.0.0.1:7878:7878` lets only this computer in. To let others in, see [Safe to share](#safe-to-share).

## Kubernetes with Helm

```bash
helm repo add dmdhrumilmistry https://dmdhrumilmistry.github.io/helm-charts
helm install indra dmdhrumilmistry/indra --namespace indra --create-namespace
```

It prints how to read the token and open the console. All options are in the
[chart's README](https://github.com/dmdhrumilmistry/helm-charts/tree/main/indra).

## Kubernetes without Helm

```bash
kubectl create namespace indra
kubectl -n indra create secret generic indra --from-literal=token="$(openssl rand -hex 24)"
kubectl -n indra apply -f https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/deploy/kubernetes/indra.yaml
```

Then open it:

```bash
echo "http://127.0.0.1:7878/?token=$(kubectl -n indra get secret indra -o jsonpath='{.data.token}' | base64 -d)"
kubectl -n indra port-forward svc/indra 7878:7878
```

Run only one copy: the agents and the database belong to one process. Two copies would not know about each other.

## Where do the agents run?

On the machines you add. In the console, open **Settings > Machines** and click **Add a machine**. The
machine connects to the console, so it has to reach it:

1. Give the console an address the machine can reach, with HTTPS (an Ingress, or a reverse proxy).
2. Open the console at **that** address. The command it shows you then has the right address in it. Opened at
   `127.0.0.1`, it would show an address inside the container.

Your proxy must let WebSockets through and keep them open for a long time.

## Settings

Most settings are locked in the browser, because the console can be reached from other computers. Two ways to
change them:

- **With files:** put a `defaults.toml` or `managed.toml` in `/etc/indra`. See
  [Organization settings](mdm.md#organization-settings). The Helm chart does it from its values.
- **In the browser:** start indra with `--allow-remote-config`. Everyone who is an admin can then change what
  indra runs.

With Docker, arguments replace the whole command, so give all of them:

```bash
docker run ... ghcr.io/dmdhrumilmistry/indra:0.25.0 serve --bind 0.0.0.0:7878 --allow-remote-config
```

## Commands in the container

```bash
docker exec indra indra db info
docker exec -it indra indra user add alice
kubectl -n indra exec -it indra-0 -- indra user add alice
```

## Safe to share

- Put HTTPS in front (an Ingress with a certificate, or a reverse proxy).
- [Add users](users-and-roles.md), so that each person signs in. Restart the container after you add the first.
- Everyone with the token, and every admin, can start agents on your machines. Treat it like a server login.

The container runs as a normal user (1000) and needs no special rights. Its own files can be read-only, as in
the Kubernetes file and the chart.

## An agent in the image

For agents that work in the container itself, add one on top:

```dockerfile
FROM ghcr.io/dmdhrumilmistry/indra:0.25.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm \
 && npm install -g @anthropic-ai/claude-code && rm -rf /var/lib/apt/lists/*
USER 1000:1000
```

Give it its key with `-e ANTHROPIC_API_KEY`. In the chart, set `image.repository`, and the key with
`existingSecretEnv`.

## Update

Your data stays, because it is on the volume. [Back it up](database.md) first.

| You use | Do this |
|---|---|
| Docker | `docker pull` the new version, `docker rm -f indra`, then the `docker run` from above with it |
| Helm | `helm repo update`, then `helm upgrade indra dmdhrumilmistry/indra -n indra --reuse-values` |
| The Kubernetes file | `kubectl apply` it again |

`indra update` does not work in a container: the new image is the update.

## Build it yourself

```bash
git clone https://github.com/dmdhrumilmistry/indra && cd indra
docker build -t indra .
```
