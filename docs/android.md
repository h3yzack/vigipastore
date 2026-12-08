# Android vault

The Android test app uses React Native and the shared Rust vault core. The
app supports creating, locking and unlocking a local vault and managing records offline.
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

There is no password reset. Clearing app data or uninstalling the app removes
its local vault. Export an encrypted backup before removing an installation.

## Manage records offline

After unlocking, search the vault or choose **New record** to add a login.
Open a record to view its details, reveal its password, copy its username or
password, edit the fields, or delete the record after confirming. Dates use the
device's local time. **Last modified** changes after a successful content edit.

Android treats copied passwords as sensitive and suppresses the clipboard
preview. VigiPastore attempts to clear its password entry after 30 seconds or when
the vault locks. Android may restrict clipboard access in the background. When
that happens, the app retries when its window regains focus. Newer clipboard
entries are left in place. Locking closes record details and discards unsaved
edits. Android blocks screenshots and recent-app previews of the vault. Saved
records remain in the vault across app restarts.

## Export and restore encrypted backups

From **All records**, open the three-dot menu and select **Backup & restore**.
Choose **Export encrypted backup** and save a `.vpgbackup` file using Android's
file picker. The vault locks when the app leaves the foreground. The prepared
encrypted file can still finish saving. If Android leaves an incomplete file
after a failed export, remove it from the selected destination.

On a device without a local vault, choose **Restore vault from backup** from
**Create your vault**. Select a backup, enter the backup's master password and
choose **Restore vault**. Unlock the restored vault with that same password.
You can use an encrypted format v2 backup from either Android or macOS.
A full Android restore requires an app installation with no local vault.
