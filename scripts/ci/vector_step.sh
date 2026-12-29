#!/bin/sh
# Runs inside the Vector image: vector_step.sh test|validate [CONFIG_ROOT]
# "exec" keeps the exit code of the check as the exit code of the container.
set -eu
root=${2:-/etc/vector}
for s in opensearch_vector_password nats_vector_password replay_password; do
  printf 'dummy-test-value' > "/run/secrets/$s"
done
case $1 in
  test) exec sh /tools/run_filtered.sh vector -- vector test "$root/conf.d/*.yaml" "$root/tests/*.yaml" ;;
  validate) exec sh /tools/run_filtered.sh status -- vector validate --no-environment "$root/conf.d/*.yaml" ;;
  *) echo "usage: vector_step.sh test|validate" >&2; exit 2 ;;
esac
