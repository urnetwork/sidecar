# Copy to env.sh in the receiving workspace. Supply these variables from your private test environment.
if [ -z "${WARP_TEST_ENV_PORTABLE_ROOT:-}" ] ||
   [ -z "${WARP_TEST_ENV_PORTABLE_POSTGRES_AUTHORITY:-}" ] ||
   [ -z "${WARP_TEST_ENV_PORTABLE_REDIS_AUTHORITY:-}" ]; then
  printf '%s\n' 'Set the portable root and both private loopback test authorities before running server tests.' >&2
  return 78
fi
export WARP_TEST_ENV_USE_PORTABLE_RESOURCES=1
export WARP_TEST_ENV_ALLOW_UNMANAGED_PORTABLE_SERVICES=1
export WARP_TEST_ENV_PORTABLE_ROOT WARP_TEST_ENV_PORTABLE_POSTGRES_AUTHORITY WARP_TEST_ENV_PORTABLE_REDIS_AUTHORITY
export BRINGYOUR_POSTGRES_HOSTNAME=127.0.0.1
export BRINGYOUR_REDIS_HOSTNAME=127.0.0.1
