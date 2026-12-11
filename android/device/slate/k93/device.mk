LOCAL_PATH := device/slate/k93

DEVICE_PACKAGE_OVERLAYS := $(LOCAL_PATH)/overlay
# The overlay's default_wallpaper is a 64x64 black square.  Not decoration:
# with software rendering AOSP's default wallpaper costs SystemUI 76 MB
# (measured in the emulator: 120 MB PSS with it, 44 MB with this one).

# ---- applications: the tablet's own, kept short -------------------------
# What every Android image is assumed to have, and core_base does not list:
# RenderScript (zygote preloads libRS as a public library and aborts without
# it), the providers and dialogs system_server and Settings reach for.
PRODUCT_PACKAGES += \
    libRS \
    librs_jni \
    libRSDriver \
    libRSCpuRef \
    libbcinfo \
    libcompiler_rt \
    bcc \
    BlockedNumberProvider \
    BookmarkProvider \
    PacProcessor \
    libpac \
    ProxyHandler \
    VpnDialogs \
    SharedStorageBackup \
    Contacts \
    Calendar \
    screenrecord \
    clatd \
    clatd.conf \
    local_time.default \
    vibrator.default

PRODUCT_COPY_FILES += \
    frameworks/av/media/libeffects/data/audio_effects.conf:system/etc/audio_effects.conf

PRODUCT_PACKAGES += \
    Launcher3Go \
    Settings \
    SystemUI \
    LatinIME \
    DocumentsUI \
    ExternalStorageProvider \
    DownloadProviderUi \
    Browser2 \
    CaptivePortalLogin \
    CertInstaller \
    KeyChain \
    DeskClock \
    ExactCalculator \
    Gallery2 \
    InputDevices \
    FusedLocation \
    StorageManager \
    Provision \
    UserDictionaryProvider \
    ContactsProvider \
    CalendarProvider \
    WallpaperCropper

# What system_server and Settings still expect of a device with no radio.
# Measured for removal later (ANDROID_DEVELOPMENT.md, memory).
PRODUCT_PACKAGES += \
    Telecom \
    TeleService \
    TelephonyProvider

# ---- graphics: no GPU driver yet ------------------------------------------
# SurfaceFlinger composes through the HWC1 path onto gralloc.default's
# framebuffer device (/dev/graphics/fb0, the kernel's simplefb) with
# SwiftShader, GLES 2 on the CPU: 8.1's SurfaceFlinger refuses anything
# less ("requires OpenGL ES 2.0 minimum to run" -- tried with PixelFlinger
# in the emulator).  Applications draw their windows with Skia on the CPU
# (ro.slate.sw_render, frameworks/base patches 0001 and 0003); one that
# asks for GL itself gets SwiftShader too.  Which software GL the system
# and the applications load is ro.slate.egl / ro.slate.app_egl
# (frameworks/native patch 0001); libGLES_android stays in the image only
# as the other value those can take.
# ro.slate.no_screenshots (frameworks/base patch 0005): no task snapshots
# and no screenshot under a rotation.  SurfaceFlinger renders screenshots
# with GL whatever the composer is; on the iPad one costs 11 s of CPU and
# the screen stands still for it.  `screencap` and the screenshot key
# still work, at that price.
# ro.opengles.version says what that GL is to the package manager: without
# it the device declares no OpenGL ES at all (reqGlEsVersion 0) and Google
# Play offers it nothing that asks for GLES 2 -- every game.  SwiftShader
# as built in 8.1 reports "OpenGL ES 2.0".
#
# The screen itself is put together without GL: hwcomposer.k93 copies and
# blends the windows onto the framebuffer with NEON (hwcomposer/, and
# frameworks/native patch 0002).  Through SwiftShader one frame of the home
# screen cost 9.5 s of CPU on the iPad's Cortex-A9.  SwiftShader is still
# what SurfaceFlinger needs to start, what draws a layer the composer
# cannot (video in YUV), and what screenshots are rendered with.
PRODUCT_PACKAGES += \
    hwcomposer.k93 \
    libGLES_android \
    gralloc.default \
    android.hardware.graphics.allocator@2.0-impl \
    android.hardware.graphics.mapper@2.0-impl \
    libEGL_swiftshader \
    libGLESv1_CM_swiftshader \
    libGLESv2_swiftshader

# ---- HALs: the defaults, in-process where 8.1 allows it ----------------
PRODUCT_PACKAGES += \
    android.hardware.keymaster@3.0-impl \
    android.hardware.keymaster@3.0-service \
    android.hardware.power@1.0-impl \
    power.default \
    android.hardware.light@2.0-impl \
    android.hardware.light@2.0-service \
    lights.k93 \
    android.hardware.memtrack@1.0-impl \
    memtrack.default \
    android.hardware.audio@2.0-impl \
    android.hardware.audio@2.0-service \
    android.hardware.audio.effect@2.0-impl \
    android.hardware.drm@1.0-impl \
    audio.primary.k93 \
    audio.primary.default \
    audio.r_submix.default \
    audio.a2dp.default \
    audio.usb.default \
    tinyplay tinycap tinymix tinypcminfo \
    libtinyalsa

# ---- cameras: the H4 ISP's two, through V4L2 -----------------------------
# camera.v4l2 is AOSP's V4L2 HAL with Slate's patch (hardware/libhardware
# 0003): the ISP streams YUYV and the HAL makes every format from it --
# 4:2:2 JPEGs at quality 95, YV12 for the preview and the video encoder.
# ro.hardware.camera=v4l2 picks it.  SlateCamera is the app (camera/): a
# SurfaceView preview, because applications here draw in software and a
# TextureView needs GL.
PRODUCT_PACKAGES += \
    camera.v4l2 \
    android.hardware.camera.provider@2.4-impl \
    android.hardware.camera.provider@2.4-service \
    SlateCamera

# ---- Bluetooth: the BCM4329's HCI, as Linux brought it up ----------------
# The kernel's hci_bcm has loaded the patch RAM already; the btlinux HAL
# (system/bt/vendor_libs/linux) takes hci0 over with an HCI user channel,
# so nothing here knows the chip.  Not with BlueZ on the Linux side running
# at the same time: one or the other has the controller.
PRODUCT_PACKAGES += \
    Bluetooth \
    bluetooth.default \
    android.hardware.bluetooth@1.0-service.btlinux

# ---- Wi-Fi: brcmfmac through nl80211 ----------------------------------
PRODUCT_PACKAGES += \
    android.hardware.wifi@1.0-service \
    libwpa_client \
    wpa_supplicant \
    wpa_supplicant.conf \
    wificond \
    wifilogd \
    hostapd

PRODUCT_PROPERTY_OVERRIDES += \
    wifi.interface=wlan0 \
    wifi.supplicant_scan_interval=30

# ---- files ------------------------------------------------------------
PRODUCT_COPY_FILES += \
    $(LOCAL_PATH)/init.k93.rc:root/init.k93.rc \
    $(LOCAL_PATH)/ueventd.k93.rc:root/ueventd.k93.rc \
    $(LOCAL_PATH)/init.k93.rc:root/init.k94.rc \
    $(LOCAL_PATH)/ueventd.k93.rc:root/ueventd.k94.rc \
    $(LOCAL_PATH)/fstab.k93:root/fstab.k93 \
    $(LOCAL_PATH)/slate-adb-fence.sh:system/bin/slate-adb-fence.sh \
    $(LOCAL_PATH)/idc/Vendor_05ac_Product_0001.idc:system/usr/idc/Vendor_05ac_Product_0001.idc \
    $(LOCAL_PATH)/keylayout/gpio-keys.kl:system/usr/keylayout/gpio-keys.kl \
    $(LOCAL_PATH)/idc/gpio-keys.idc:system/usr/idc/gpio-keys.idc \
    $(LOCAL_PATH)/audio/audio_policy_configuration.xml:system/vendor/etc/audio_policy_configuration.xml \
    frameworks/av/services/audiopolicy/config/a2dp_audio_policy_configuration.xml:system/vendor/etc/a2dp_audio_policy_configuration.xml \
    frameworks/av/services/audiopolicy/config/primary_audio_policy_configuration.xml:system/vendor/etc/primary_audio_policy_configuration.xml \
    frameworks/av/services/audiopolicy/config/r_submix_audio_policy_configuration.xml:system/vendor/etc/r_submix_audio_policy_configuration.xml \
    frameworks/av/services/audiopolicy/config/usb_audio_policy_configuration.xml:system/vendor/etc/usb_audio_policy_configuration.xml \
    frameworks/av/services/audiopolicy/config/default_volume_tables.xml:system/vendor/etc/default_volume_tables.xml \
    frameworks/av/services/audiopolicy/config/audio_policy_volumes.xml:system/vendor/etc/audio_policy_volumes.xml \
    frameworks/av/media/libstagefright/data/media_codecs_google_audio.xml:system/vendor/etc/media_codecs_google_audio.xml \
    $(LOCAL_PATH)/media_codecs_slate_video.xml:system/vendor/etc/media_codecs_slate_video.xml \
    $(LOCAL_PATH)/media_codecs.xml:system/vendor/etc/media_codecs.xml \
    frameworks/native/data/etc/tablet_core_hardware.xml:system/etc/permissions/tablet_core_hardware.xml \
    frameworks/native/data/etc/android.hardware.wifi.xml:system/etc/permissions/android.hardware.wifi.xml \
    frameworks/native/data/etc/android.hardware.touchscreen.multitouch.jazzhand.xml:system/etc/permissions/android.hardware.touchscreen.multitouch.jazzhand.xml \
    frameworks/native/data/etc/android.software.app_widgets.xml:system/etc/permissions/android.software.app_widgets.xml \
    frameworks/native/data/etc/android.hardware.ethernet.xml:system/etc/permissions/android.hardware.ethernet.xml \
    frameworks/native/data/etc/android.hardware.camera.xml:system/etc/permissions/android.hardware.camera.xml \
    frameworks/native/data/etc/android.hardware.camera.front.xml:system/etc/permissions/android.hardware.camera.front.xml \
    frameworks/native/data/etc/android.hardware.bluetooth.xml:system/etc/permissions/android.hardware.bluetooth.xml \
    frameworks/native/data/etc/android.hardware.bluetooth_le.xml:system/etc/permissions/android.hardware.bluetooth_le.xml

# ---- graphics: the GPU, for applications that draw with OpenGL ES -------
# Mesa with this port's driver for the PowerVR SGX543MP2, built for Android
# by android/gpu/build.sh; android/scripts/build.sh puts its output in
# gpu/prebuilt before the build.  An application that asks for GL gets it
# (ro.slate.app_egl=mesa); the system's own processes, and the screen's
# composition, stay as they are.  A window is rendered on the GPU into the
# driver's own memory and copied into the window's buffer at eglSwapBuffers
# (android/gpu/patches/0002): gralloc and the composer know nothing of it.
# /vendor/etc/sgx2d is where the driver looks for its data, which is not in
# the image (slate-android binds it there; made from Apple's firmware, see
# devices/a5/docs/GPU.md).  Without the data, or without these libraries,
# the EGL loader gives the application SwiftShader instead (frameworks/
# native patch 0001); persist.slate.app_egl=swiftshader asks for that.
SLATE_GPU := device/slate/k93/gpu/prebuilt
ifneq ($(wildcard $(SLATE_GPU)/lib/egl/libEGL_mesa.so),)
SLATE_APP_EGL := mesa
PRODUCT_COPY_FILES += \
    $(SLATE_GPU)/lib/egl/libEGL_mesa.so:$(TARGET_COPY_OUT_VENDOR)/lib/egl/libEGL_mesa.so \
    $(SLATE_GPU)/lib/egl/libGLESv1_CM_mesa.so:$(TARGET_COPY_OUT_VENDOR)/lib/egl/libGLESv1_CM_mesa.so \
    $(SLATE_GPU)/lib/egl/libGLESv2_mesa.so:$(TARGET_COPY_OUT_VENDOR)/lib/egl/libGLESv2_mesa.so \
    $(SLATE_GPU)/lib/libgallium_dri.so:$(TARGET_COPY_OUT_VENDOR)/lib/libgallium_dri.so \
    $(SLATE_GPU)/etc/NOTICE.mesa.txt:$(TARGET_COPY_OUT_VENDOR)/etc/NOTICE.mesa.txt \
    device/slate/k93/gpu/sgx2d.README:$(TARGET_COPY_OUT_VENDOR)/etc/sgx2d/README
else
SLATE_APP_EGL := swiftshader
endif

# ---- properties -------------------------------------------------------
# ro.config.media_vol_default: AOSP starts media at 5 of 15, which is -33 dB
# here -- films were silent on the speaker while system sounds (-11 dB) were
# heard.  11 of 15 is about -12 dB.  Only for a new /data; an existing one
# keeps the volume it has stored.
PRODUCT_PROPERTY_OVERRIDES += \
    ro.sf.lcd_density=160 \
    ro.slate.egl=swiftshader \
    ro.slate.app_egl=$(SLATE_APP_EGL) \
    ro.opengles.version=131072 \
    ro.slate.no_screenshots=true \
    ro.config.media_vol_default=11 \
    ro.zygote.disable_gl_preload=true \
    ro.slate.sw_render=true \
    ro.config.avoid_gfx_accel=true \
    ro.radio.noril=true \
    ro.carrier=wifi-only \
    config.disable_rtt=true \
    config.disable_consumerir=true \
    ro.config.nocheckin=1 \
    service.adb.tcp.port=5555 \
    ro.adb.secure=0 \
    debug.sf.nobootanimation=0 \
    ro.sys.sdcardfs=false \
    persist.sys.sdcardfs=force_off \
    ro.build.slate.edition=android \
    ro.hardware.camera=v4l2 \
    ro.slate.camera.orientation.back=0 \
    ro.slate.camera.orientation.front=0

# every process starts with Dalvik's small-device defaults
# ART's debug build (libartd.so, dex2oatd and the rest, 9 MB): nothing on
# the tablet runs it, and the image has to fit beside iOS.
PRODUCT_ART_TARGET_INCLUDE_DEBUG_BUILD := false

$(call inherit-product, frameworks/native/build/tablet-dalvik-heap.mk)
