#include <jni.h>
#include <stdlib.h>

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
    const char* cState = (*env)->GetStringUTFChars(env, stateDir, NULL);
    const char* cCache = (*env)->GetStringUTFChars(env, cacheDir, NULL);
    const char* cHost = (*env)->GetStringUTFChars(env, hostname, NULL);
    const char* cKey = (*env)->GetStringUTFChars(env, authKey, NULL);
    const char* cCtrl = (*env)->GetStringUTFChars(env, controlUrl, NULL);

    char* out = tsnet_start(
        (char*)cState,
        (char*)cCache,
        (char*)cHost,
        (char*)cKey,
        (char*)cCtrl,
        acceptSubnets ? 1 : 0
    );

    (*env)->ReleaseStringUTFChars(env, stateDir, cState);
    (*env)->ReleaseStringUTFChars(env, cacheDir, cCache);
    (*env)->ReleaseStringUTFChars(env, hostname, cHost);
    (*env)->ReleaseStringUTFChars(env, authKey, cKey);
    (*env)->ReleaseStringUTFChars(env, controlUrl, cCtrl);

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
    const char* cJson = (*env)->GetStringUTFChars(env, interfacesJson, NULL);
    tsnet_update_interfaces((char*)cJson);
    (*env)->ReleaseStringUTFChars(env, interfacesJson, cJson);
}

JNIEXPORT jstring JNICALL
Java_com_magicalane_android_tailscale_TailscaleBridge_nativePingPeer(
    JNIEnv* env,
    jclass clazz,
    jstring ip
) {
    const char* cIp = (*env)->GetStringUTFChars(env, ip, NULL);
    char* out = tsnet_ping_peer((char*)cIp);
    (*env)->ReleaseStringUTFChars(env, ip, cIp);
    return to_jstring_and_free(env, out);
}
