LOCAL_PATH := $(call my-dir)

# Slate OS's camera: Camera2, a SurfaceView preview (applications draw in
# software here, and a TextureView needs GL), JPEGs to DCIM/Camera.
include $(CLEAR_VARS)
LOCAL_PACKAGE_NAME := SlateCamera
LOCAL_MODULE_TAGS := optional
LOCAL_SDK_VERSION := current
LOCAL_SRC_FILES := $(call all-java-files-under, src)
LOCAL_RESOURCE_DIR := $(LOCAL_PATH)/res
LOCAL_PROGUARD_ENABLED := disabled
LOCAL_DEX_PREOPT := false
include $(BUILD_PACKAGE)
