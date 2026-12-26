#!/bin/sh
# Expose a simulator PTY as a ttyS* node Chrome's Web Serial picker lists.
#   sudo ./pty_link.sh /dev/pts/N [ttyS31]
#   sudo ./pty_link.sh --restore [ttyS31]
set -e
ttyS=${2:-/dev/ttyS31}

if [ "$1" = "--restore" ]; then
  rm -f "$ttyS"
  [ -e "$ttyS.orig" ] && mv "$ttyS.orig" "$ttyS"
  echo "restored $ttyS"
  exit 0
fi

case "$1" in
  /dev/pts/*) ;;
  *) echo "usage: $0 /dev/pts/N [ttyS31]"; exit 1 ;;
esac

[ -e "$ttyS" ] && [ ! -e "$ttyS.orig" ] && mv "$ttyS" "$ttyS.orig"
ln -sfn "$1" "$ttyS"
echo "$ttyS -> $1"
