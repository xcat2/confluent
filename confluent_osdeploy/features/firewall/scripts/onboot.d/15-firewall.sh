#!/bin/bash
# a diskless node starts from the image state on every boot
if ! systemctl cat firewalld.service > /dev/null 2>&1; then
    [ "$CONFLUENT_FEATURE_VALUE" = disable ] && exit 0
    echo "firewalld is not installed" >&2
    exit 1
fi
case "$CONFLUENT_FEATURE_VALUE" in
    disable) systemctl disable --now firewalld ;;
    enable)  systemctl enable --now firewalld ;;
esac
