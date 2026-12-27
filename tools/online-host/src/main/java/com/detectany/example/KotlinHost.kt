package com.detectany.example

import com.detectany.online.OnlineSdk

fun submit(client: OnlineSdk, callback: (OnlineSdk.Receipt) -> Unit): OnlineSdk.CancelHandle =
    client.collectAndSubmit(OnlineSdk.Tier.L1, callback)
