-keep public class com.detectany.online.OnlineSdk { public *; }
-keep public class com.detectany.online.OnlineSdk$* { public *; }
-keep class com.detectany.core.nativeplatform.** { *; }
-keep class com.detectany.protocol.v1.** extends com.google.protobuf.GeneratedMessageLite { <fields>; }

-keepclassmembers class * extends com.google.protobuf.GeneratedMessageLite { <fields>; }
