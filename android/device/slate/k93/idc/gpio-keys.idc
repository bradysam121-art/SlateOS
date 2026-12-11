# The iPad 2's buttons (gpio-keys).
#
# Android 8.1 lets a key wake the device only if it comes from an external
# device (InputReader: POLICY_FLAG_WAKE), apart from Power, which the policy
# wakes on by itself.  Asleep (the screen times out after a minute) the Home
# button did nothing.  "Not internal" makes Home wake it as on iOS; the
# volume keys are media keys and still do not.
device.internal = 0
