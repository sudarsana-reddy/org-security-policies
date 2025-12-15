package docker.baseline

deny[msg] {
  input.from == "latest"
  msg := "Using :latest tag is not allowed"
}

deny[msg] {
  not input.user
  msg := "Container must run as non-root user"
}

deny[msg] {
  input.exposed_ports[_] == 22
  msg := "Port 22 must not be exposed"
}
