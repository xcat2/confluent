#!/bin/sh
# ssh-add and ssh ask again forever while the answer is wrong
case "$1" in "Bad passphrase"*|"The authenticity of host"*) exit 1;; esac
echo $CONFLUENT_SSH_PASSPHRASE
