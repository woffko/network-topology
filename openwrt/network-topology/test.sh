#!/bin/sh

case "$1" in
	network-topology)
		network-topologyd --version | grep -F "$2" &&
			network-topologyd --self-test
		;;
esac
