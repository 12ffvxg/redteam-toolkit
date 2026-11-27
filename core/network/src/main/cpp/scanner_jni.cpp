#include <jni.h>
#include <string>
#include <vector>
#include <functional>
#include <android/log.h>
#include "scanner/scanner.h"

#define LOG_TAG "RedTeamScanner"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

using namespace redteam::scanner;

static Scanner* g_scanner = nullptr;
static JavaVM* g_jvm = nullptr;

struct JniCallbacks {
    jobject progress_callback = nullptr;
    jobject host_callback = nullptr;
    jobject complete_callback = nullptr;
    jmethodID progress_method = nullptr;
    jmethodID host_method = nullptr;
    jmethodID complete_method = nullptr;
};

static JniCallbacks g_callbacks;

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    g_jvm = vm;
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT void JNICALL JNI_OnUnload(JavaVM* vm, void* reserved) {
    if (g_scanner) {
        delete g_scanner;
        g_scanner = nullptr;
    }
}

static void call_progress_callback(float percent, const std::string& target) {
    JNIEnv* env = nullptr;
    g_jvm->AttachCurrentThread(&env, nullptr);
    if (env && g_callbacks.progress_callback && g_callbacks.progress_method) {
        jstring jtarget = env->NewStringUTF(target.c_str());
        env->CallVoidMethod(g_callbacks.progress_callback, g_callbacks.progress_method, percent, jtarget);
        env->DeleteLocalRef(jtarget);
    }
    g_jvm->DetachCurrentThread();
}

static void call_host_callback(const HostResult& host) {
    JNIEnv* env = nullptr;
    g_jvm->AttachCurrentThread(&env, nullptr);
    if (env && g_callbacks.host_callback && g_callbacks.host_method) {
        // Convert to JSON
        std::string json = host_to_json(host);
        jstring jjson = env->NewStringUTF(json.c_str());
        env->CallVoidMethod(g_callbacks.host_callback, g_callbacks.host_method, jjson);
        env->DeleteLocalRef(jjson);
    }
    g_jvm->DetachCurrentThread();
}

static void call_complete_callback(const std::vector<HostResult>& results) {
    JNIEnv* env = nullptr;
    g_jvm->AttachCurrentThread(&env, nullptr);
    if (env && g_callbacks.complete_callback && g_callbacks.complete_method) {
        std::string json = results_to_json(results);
        jstring jjson = env->NewStringUTF(json.c_str());
        env->CallVoidMethod(g_callbacks.complete_callback, g_callbacks.complete_method, jjson);
        env->DeleteLocalRef(jjson);
    }
    g_jvm->DetachCurrentThread();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeInit(JNIEnv* env, jobject thiz, jstring configJson) {
    const char* json = env->GetStringUTFChars(configJson, nullptr);

    if (g_scanner) {
        delete g_scanner;
    }
    g_scanner = new Scanner();

    ScanConfig config;
    // Parse JSON - simplified for brevity
    // Full implementation would use a JSON parser

    bool result = g_scanner->initialize(config);

    env->ReleaseStringUTFChars(configJson, json);
    return result;
}

extern "C" JNIEXPORT void JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeScan(JNIEnv* env, jobject thiz,
                                                         jlong progressCallback, jlong hostCallback, jlong completeCallback) {
    if (!g_scanner) return;

    // Store callback references
    g_callbacks.progress_callback = env->NewGlobalRef(reinterpret_cast<jobject>(progressCallback));
    g_callbacks.host_callback = env->NewGlobalRef(reinterpret_cast<jobject>(hostCallback));
    g_callbacks.complete_callback = env->NewGlobalRef(reinterpret_cast<jobject>(completeCallback));

    jclass progressClass = env->GetObjectClass(g_callbacks.progress_callback);
    g_callbacks.progress_method = env->GetMethodID(progressClass, "onProgress", "(FLjava/lang/String;)V");

    jclass hostClass = env->GetObjectClass(g_callbacks.host_callback);
    g_callbacks.host_method = env->GetMethodID(hostClass, "onHost", "(Ljava/lang/String;)V");

    jclass completeClass = env->GetObjectClass(g_callbacks.complete_callback);
    g_callbacks.complete_method = env->GetMethodID(completeClass, "onComplete", "(Ljava/lang/String;)V");

    g_scanner->scan(
        call_progress_callback,
        call_host_callback,
        call_complete_callback
    );
}

extern "C" JNIEXPORT void JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeCancel(JNIEnv* env, jobject thiz) {
    if (g_scanner) {
        g_scanner->cancel();
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeIsRunning(JNIEnv* env, jobject thiz) {
    return g_scanner && g_scanner->is_running();
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeCreateProgressCallback(JNIEnv* env, jobject thiz, jobject callback) {
    return reinterpret_cast<jlong>(env->NewGlobalRef(callback));
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeCreateHostCallback(JNIEnv* env, jobject thiz, jobject callback) {
    return reinterpret_cast<jlong>(env->NewGlobalRef(callback));
}

extern "C" JNIEXPORT jlong JNICALL
Java_com_ollie_redteam_network_NetworkModule_nativeCreateCompleteCallback(JNIEnv* env, jobject thiz, jobject callback) {
    return reinterpret_cast<jlong>(env->NewGlobalRef(callback));
}

std::string host_to_json(const HostResult& host) {
    std::string json = "{";
    json += "\"ip\":\"" + host.ip + "\",";
    json += "\"hostname\":\"" + host.hostname + "\",";
    json += "\"up\":" + (host.up ? "true" : "false") + ",";
    json += "\"ports\":[";
    for (size_t i = 0; i < host.ports.size(); ++i) {
        const auto& p = host.ports[i];
        json += "{\"port\":" + std::to_string(p.port) + ",";
        json += "\"open\":" + (p.open ? "true" : "false") + ",";
        json += "\"service\":\"" + p.service + "\",";
        json += "\"banner\":\"" + p.banner + "\",";
        json += "\"version\":\"" + p.version + "\"}";
        if (i < host.ports.size() - 1) json += ",";
    }
    json += "],";
    json += "\"osGuess\":\"" + host.os_guess + "\",";
    json += "\"rttMs\":" + std::to_string(host.rtt_ms);
    json += "}";
    return json;
}

std::string results_to_json(const std::vector<HostResult>& results) {
    std::string json = "[";
    for (size_t i = 0; i < results.size(); ++i) {
        json += host_to_json(results[i]);
        if (i < results.size() - 1) json += ",";
    }
    json += "]";
    return json;
}