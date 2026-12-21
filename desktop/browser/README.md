# Chrome autofill on macOS

Open and unlock VigiPastore, then select **Settings → Browser → Set up Chrome
autofill**. Open the VigiPastore extension in Chrome and choose **Connect to
VigiPastore**. Compare the codes in both apps and approve the connection on
desktop. The Chrome popup may close when focus moves to VigiPastore. Reopen
the popup after approving. To authorize a different Chrome profile, first
choose **Disconnect** in desktop settings.

Open the extension on a matching HTTPS login page, then select the account
to fill. The saved website must have the same origin as the open page,
including its port. Autofill supports a visible username and password in
one top-level form with a same-origin POST destination. Review the result
and submit the form yourself.

The extension uses Chrome Native Messaging and a private local socket to
talk to the running desktop app. Chrome stores only its profile's
authorization token in extension-local storage. Vault logins stay in the
desktop vault. Only the requested credentials are sent for a fill, and the
extension keeps them in memory for that action. Locking, switching vaults,
disconnecting and quitting invalidate pending fills. The website can read
credentials after they are filled into its form.

## Development

1. Run the macOS desktop app from a debug build. For a development vault
   use the existing `development-vault-creation` feature and a separate
   `VIGIPASTORE_DEV_DATA_DIR`.
2. In an isolated Chrome profile, open `chrome://extensions` and load the
   unpacked `desktop/browser/chrome` directory. Its manifest public key
   keeps the development extension ID stable.
3. Set up Chrome autofill in desktop settings. The app registers its running
   executable as a Native Messaging host for that extension ID. With a
   development build, `VIGIPASTORE_DEV_CHROME_HOST_DIR` can point at an
   isolated Chrome user data directory's `NativeMessagingHosts` subdirectory.
4. Use synthetic logins. Run `npm test` from `desktop` for the interface and
   form tests, and run the desktop Cargo tests for native authorization and
   session checks.

The public macOS build enables Chrome setup when built with
`VIGIPASTORE_CHROME_EXTENSION_ID` set to the distributed extension's
32-character Chrome ID. The macOS release workflow reads the GitHub variable
of the same name. Development IDs and the host-directory override are
only used by debug builds. Chrome Web Store publication is separate from
building the desktop app.
