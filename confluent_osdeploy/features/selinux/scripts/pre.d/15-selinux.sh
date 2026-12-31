#!/bin/bash
case "$CONFLUENT_FEATURE_VALUE" in
    disable)    echo "selinux --disabled"   >> /tmp/kickstart.features ;;
    permissive) echo "selinux --permissive" >> /tmp/kickstart.features ;;
    enforcing)  echo "selinux --enforcing"  >> /tmp/kickstart.features ;;
esac
