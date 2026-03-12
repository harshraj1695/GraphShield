FROM ubuntu:22.04

RUN apt-get update && \
    apt-get install -y build-essential meson ninja-build libnuma-dev

WORKDIR /app

COPY . .

RUN make

CMD ["./graphshield"]