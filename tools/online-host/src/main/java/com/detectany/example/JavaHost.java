package com.detectany.example;

import com.detectany.online.OnlineSdk;

public final class JavaHost {
    public static OnlineSdk.CancelHandle submit(OnlineSdk client, OnlineSdk.Callback callback) {
        return client.collectAndSubmit(OnlineSdk.Tier.L1, callback);
    }
}
