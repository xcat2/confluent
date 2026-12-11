#!/bin/bash
case "$CONFLUENT_FEATURE_VALUE" in
    disable) echo "firewall --disabled" >> /tmp/kickstart.features ;;
    enable)  echo "firewall --enabled"  >> /tmp/kickstart.features ;;
esac
