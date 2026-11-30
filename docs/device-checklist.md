# CameraK 2.0 Release Candidate Device Checklist

- [ ] Android: preview attach/detach, rotation & Activity recreation (`CameraPreview(holder)`)
- [ ] Android: capture without preview while analyzer is bound/streaming & after preview leaves screen
- [ ] Android: `CameraKError.CameraDisabled` handling during active capture
- [ ] Android: `ImageFormat.PNG` upright EXIF output & unique `<prefix>_<epoch ms>_<8 hex>.<ext>` filenames
- [ ] Android: `MediaSaverPlugin` `DOCUMENTS` (`MediaStore.Files` on API 29+) and custom folder names
- [ ] Android 13+: logical/physical lens filtering & stream use cases (`PREVIEW`, `STILL_CAPTURE`)
- [ ] iOS / Mac Catalyst: preview layer release on `PlatformPreviewSource.releasePreviewLayer`, no stall on close/start, Vision QR decoding
- [ ] Desktop (macOS / Linux / Windows): single grab loop preview/capture/recording, `NativeLibraryMissing` check, `RATIO_9_16` -> `16:9`
