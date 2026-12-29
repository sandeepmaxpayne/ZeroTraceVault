# Preserve JNI bridge entry points invoked by libvault_gpu_crypto.so
-keep class com.zerotrace.vault.core.crypto.NativeGpuBridge {
    native <methods>;
}
-keepclassmembers class com.zerotrace.vault.core.crypto.NativeGpuBridge {
    *;
}

# Preserve WorkManager Worker constructor
-keep class com.zerotrace.vault.data.worker.EncryptionWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# Preserve Media3 custom DataSource classes
-keep class * extends androidx.media3.datasource.BaseDataSource { *; }
