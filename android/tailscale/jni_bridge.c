#ifdef __ANDROID__

#include <jni.h>
#include <stdlib.h>

extern void tsnet_init_env(char* stateDir, char* cacheDir);
extern char* tsnet_start(
    char* stateDir,
    char* cacheDir,
    char* hostname,
    char* authKey,
    char* controlUrl,
    int acceptSubnets
);
extern int tsnet_stop(void);
extern int tsnet_logout(void);
extern char* tsnet_status_json(void);
extern void tsnet_update_interfaces(char* rawJson);
extern void tsnet_set_upstream_proxy(int port, char* user, char* pass);
extern char* tsnet_get_logs_json(int limit);
extern char* tsnet_ping_peer(char* ip);
extern void tsnet_free_string(char* p);

static jstring to_jstring_and_free(JNIEnv* env, char* s) {
    if (s == NULL) {
        return (*env)->NewStringUTF(env, "{}");
    }
    jstring res = (*env)->NewStringUTF(env, s);
    tsnet_free_string(s);
    return res;
}

static const char* get_utf_safe(JNIEnv* env, jstring s, const char** raw_out) {
    if (s == NULL) {
        *raw_out = NULL;
        return "";
    }
    const char* p = (*env)->GetStringUTFChars(env, s, NULL);
    if (p == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        *raw_out = NULL;
        return "";
    }
    *raw_out = p;
    return p;
}

static void release_utf_safe(JNIEnv* env, jstring s, const char* raw) {
    if (s != NULL && raw != NULL) {
        (*env)->ReleaseStringUTFChars(env, s, raw);
    }
}

JNIEXPORT void JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeInitEnv(
    JNIEnv* env,
    jclass clazz,
    jstring stateDir,
    jstring cacheDir
) {
    const char* rawState = NULL;
    const char* rawCache = NULL;
    const char* cState = get_utf_safe(env, stateDir, &rawState);
    const char* cCache = get_utf_safe(env, cacheDir, &rawCache);
    tsnet_init_env((char*)cState, (char*)cCache);
    release_utf_safe(env, stateDir, rawState);
    release_utf_safe(env, cacheDir, rawCache);
}

JNIEXPORT jstring JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeStart(
    JNIEnv* env,
    jclass clazz,
    jstring stateDir,
    jstring cacheDir,
    jstring hostname,
    jstring authKey,
    jstring controlUrl,
    jboolean acceptSubnets
) {
    const char* rawState = NULL;
    const char* rawCache = NULL;
    const char* rawHost = NULL;
    const char* rawKey = NULL;
    const char* rawCtrl = NULL;
    const char* cState = get_utf_safe(env, stateDir, &rawState);
    const char* cCache = get_utf_safe(env, cacheDir, &rawCache);
    const char* cHost = get_utf_safe(env, hostname, &rawHost);
    const char* cKey = get_utf_safe(env, authKey, &rawKey);
    const char* cCtrl = get_utf_safe(env, controlUrl, &rawCtrl);

    char* out = tsnet_start(
        (char*)cState,
        (char*)cCache,
        (char*)cHost,
        (char*)cKey,
        (char*)cCtrl,
        acceptSubnets ? 1 : 0
    );

    release_utf_safe(env, stateDir, rawState);
    release_utf_safe(env, cacheDir, rawCache);
    release_utf_safe(env, hostname, rawHost);
    release_utf_safe(env, authKey, rawKey);
    release_utf_safe(env, controlUrl, rawCtrl);

    return to_jstring_and_free(env, out);
}

JNIEXPORT jboolean JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeStop(JNIEnv* env, jclass clazz) {
    return tsnet_stop() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeLogout(JNIEnv* env, jclass clazz) {
    return tsnet_logout() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeGetStatusJson(JNIEnv* env, jclass clazz) {
    return to_jstring_and_free(env, tsnet_status_json());
}

JNIEXPORT void JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeUpdateInterfaces(
    JNIEnv* env,
    jclass clazz,
    jstring interfacesJson
) {
    const char* rawJson = NULL;
    const char* cJson = get_utf_safe(env, interfacesJson, &rawJson);
    tsnet_update_interfaces((char*)cJson);
    release_utf_safe(env, interfacesJson, rawJson);
}

JNIEXPORT void JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeSetUpstreamProxy(
    JNIEnv* env,
    jclass clazz,
    jint port,
    jstring user,
    jstring pass
) {
    const char* rawUser = NULL;
    const char* rawPass = NULL;
    const char* cUser = get_utf_safe(env, user, &rawUser);
    const char* cPass = get_utf_safe(env, pass, &rawPass);
    tsnet_set_upstream_proxy((int)port, (char*)cUser, (char*)cPass);
    release_utf_safe(env, user, rawUser);
    release_utf_safe(env, pass, rawPass);
}

JNIEXPORT jstring JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativeGetLogsJson(
    JNIEnv* env,
    jclass clazz,
    jint limit
) {
    return to_jstring_and_free(env, tsnet_get_logs_json((int)limit));
}

JNIEXPORT jstring JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativePingPeer(
    JNIEnv* env,
    jclass clazz,
    jstring ip
) {
    const char* rawIp = NULL;
    const char* cIp = get_utf_safe(env, ip, &rawIp);
    char* out = tsnet_ping_peer((char*)cIp);
    release_utf_safe(env, ip, rawIp);
    return to_jstring_and_free(env, out);
}

#else
typedef int mgl_jni_bridge_unused;
#endif
