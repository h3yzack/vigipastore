# Android vault foundation

The Android test app uses React Native and the shared Rust vault core. The
foundation supports creating, locking and unlocking a local vault offline.
It uses vault format v2 and stores the vault under Android's private
no-backup directory. Use test credentials only.

## Build and install

Use macOS or Linux with Node.js 22, JDK 17, Rust 1.100.1 and the Android SDK.
Set `ANDROID_HOME` to the SDK directory and install the following components:

```sh
sdkmanager 'platform-tools' 'platforms;android-37.0' 'build-tools;37.0.0' 'build-tools;36.0.0' 'ndk;27.1.12297006' 'cmake;3.22.1'
rustup target add aarch64-linux-android
npm ci --prefix mobile
(cd mobile/android && ./gradlew --no-daemon :app:assembleRelease)
```

The test APK is produced at
`mobile/android/app/build/outputs/apk/release/app-release.apk`. It uses
development signing and includes the JavaScript bundle so Metro is not
required. Install it on an ARM64 Android device using:

```sh
"$ANDROID_HOME/platform-tools/adb" install -r mobile/android/app/build/outputs/apk/release/app-release.apk
```

## Verify the offline vault

1. Disable Wi-Fi and mobile data and open the app.
2. Create a vault using a test master password and its confirmation.
3. Lock the vault and confirm that a wrong password leaves it locked.
4. Unlock, send the app to the background and return. Confirm the app is locked.
5. Force stop and reopen the app. Unlock the same vault with its master password.
6. Repeat by putting the app in the background while an unlock is in progress.
   Returning to the app must require a new unlock.

There is no password recovery or manual backup in this test app. Clearing app
data or uninstalling the app removes its local vault.
