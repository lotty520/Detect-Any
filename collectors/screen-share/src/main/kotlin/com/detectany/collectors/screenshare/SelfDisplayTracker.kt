package com.detectany.collectors.screenshare

import android.app.Activity
import android.content.Context
import com.detectany.core.nativeplatform.views.screen.DisplayView

object SelfDisplayTracker {
    private val view get() = VirtualDisplayClassifier.view
    fun update(activity: Activity) = view.update(activity)
    fun remove(activity: Activity) = view.remove(activity)
    internal fun withinBudget(elapsedNs: Long) = DisplayView.withinBudget(elapsedNs)
    internal fun sample(context: Context) = VirtualDisplayClassifier.result(view.sample(context))
}
