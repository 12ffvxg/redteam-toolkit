#include <jni.h>
#include <string>
#include <android/log.h>

#define LOG_TAG "RedTeamNative"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jstring JNICALL
Java_com_ollie_redteam_RedTeamApplication_stringFromJNI(
    JNIEnv* env,
    jobject /* this */) {
    std::string hello = "RedTeam Toolkit Native Library Loaded";
    return env->NewStringUTF(hello.c_str());
}

extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* vm, void* reserved) {
    LOGD("RedTeam native library loaded");
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL
JNI_OnUnload(JavaVM* vm, void* reserved) {
    LOGD("RedTeam native library unloaded");
}