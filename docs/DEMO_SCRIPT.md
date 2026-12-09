# NetSentry 3-Minute Demo Script

1. **Launch (`make dev`):** Start backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:3000`).
2. **One-Click Sample:** Click **Analyze sample capture** on Overview to upload `sample-capture.pcap` through `POST /api/analyses` and run the real C++ `dpi_engine`.
3. **Overview & Honesty:** Show total packets (`201`), alerts (`7`), evaluated rules (`5/6`, with `UNUSUAL_OUTBOUND` `UNAVAILABLE` because `internal_cidrs` is empty), and the Capture Visibility notice.
4. **Flows & Alerts:** Open **Flows** to inspect real C++ flows and export CSV; open **Alerts** to filter by severity/rule and inspect 1-based Wireshark frame references and display filters.
5. **Stop (`make stop`):** Cleanly shut down both servers.
