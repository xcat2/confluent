#!/bin/bash
# kernelargs set disable and permissive, enforcing needs SELinux in the image
[ "$CONFLUENT_FEATURE_VALUE" = enforcing ] || exit 0
case "$(getenforce 2>/dev/null)" in
    Enforcing) ;;
    Permissive) setenforce 1 ;;
    *) echo "SELinux is not enabled in this image, enforcing needs imgutil build --selinux" >&2
       exit 1 ;;
esac
