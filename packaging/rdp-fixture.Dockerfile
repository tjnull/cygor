FROM debian:trixie-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    freerdp3-shadow-x11 xvfb xrdp xorgxrdp xterm && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash cygortest && echo 'cygortest:cygor-test-only' | chpasswd && \
    printf '#!/bin/sh\nexec /usr/bin/xterm\n' > /etc/xrdp/startwm.sh
COPY rdp-fixture.sh /usr/local/bin/rdp-fixture
ENTRYPOINT ["sh", "/usr/local/bin/rdp-fixture"]
