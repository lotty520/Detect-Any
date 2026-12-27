package com.detectany.app

import android.app.Activity
import android.app.Application
import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.util.Log
import java.io.File
import kotlin.concurrent.thread

/** Debug only. Arm a single cold launch using run-as and a private, empty marker file. */
class RuntimeReviewProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        val app = context?.applicationContext as? DetectAnyApp ?: return false
        // A pending legacy review must not run a second L2 scan in the SDK build.
        if (app.collectionController != null) return true
        val marker = File(app.filesDir, "runtime-review.once")
        if (!marker.isFile || !marker.delete()) return true
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityResumed(activity: Activity) {
                if (activity !is MainActivity) return
                app.unregisterActivityLifecycleCallbacks(this)
                thread(name = "RuntimeReview") {
                    try {
                        RuntimeReview.sample(app) { Log.i("DA-Review", it) }
                        Log.i("DA-Review", "complete")
                    } catch (_: RuntimeException) {
                        Log.w("DA-Review", "incomplete")
                    } catch (_: LinkageError) {
                        Log.w("DA-Review", "unavailable")
                    }
                }
            }

            override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
        return true
    }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun getType(uri: Uri): String? = null
}
