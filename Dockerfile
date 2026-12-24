FROM ubuntu:22.04 AS build

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        cmake \
        gawk \
        grep \
        libgl1-mesa-dev \
        libpcap-dev \
        qt6-base-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN make CXX=c++ test \
    && cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build-linux -j \
    && cp build-linux/ids build-linux/ids_gui build-linux/make_pcap /usr/local/bin/

FROM ubuntu:22.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        libgl1 \
        libpcap0.8 \
        libqt6core6 \
        libqt6gui6 \
        libqt6widgets6 \
        libxcb-cursor0 \
        libxcb-icccm4 \
        libxcb-image0 \
        libxcb-keysyms1 \
        libxcb-render-util0 \
        libxcb-shape0 \
        libxcb-xinerama0 \
        libxcb-xkb1 \
        libxkbcommon-x11-0 \
        qt6-qpa-plugins \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /usr/local/bin/ids /usr/local/bin/ids_gui /usr/local/bin/make_pcap ./
COPY --from=build /src/demo ./demo
COPY --from=build /src/demo/rules.ini ./rules.ini

ENTRYPOINT ["./ids"]
