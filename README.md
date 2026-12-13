# goin14 2.0.0

Read-only Linux TCP socket inspection, using procfs and the Go standard library. GPLv3. Target Go 1.27.

## Build and run

```sh
go build -o goin14 .
sudo ./goin14
sudo ./goin14 -stats
sudo ./goin14 -summary
sudo ./goin14 -watch 2s
sudo ./goin14 -state LISTEN
sudo ./goin14 -port 3306
sudo ./goin14 -local-ip ::1
sudo ./goin14 -resolve
sudo ./goin14 -format json
sudo ./goin14 -export snapshot.json -export-format json
go test -race ./...
```

JSON socket records include address family, inode, UID and kernel transmit/receive queue values. Shared inode owners are listed in the process string. Attribution is best effort, subject to procfs permissions and races. Collection is scoped to the current network namespace. DNS resolution is opt-in and may generate network traffic.

Configuration uses JSON (`-config config.json`); duration fields are integer nanoseconds. SIGHUP reloads validated configuration. Exports create new files with mode 0600 and refuse to overwrite existing files; use a fresh path for each export. Repeated watch exports to the same path will stop with an error. JSON watch emits successive JSON documents, not a single array. Queue telemetry is available in JSON, not the table. Lifecycle tracking, namespace enumeration, atomic export and baseline comparison are not implemented.
