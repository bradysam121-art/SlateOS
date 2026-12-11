/*
 * Slate OS: the camera.
 *
 * Camera2 with a SurfaceView preview (applications here draw in software,
 * and a TextureView needs GL); hwcomposer.k93 shows the preview's YV12
 * buffers itself.  A photo is the HAL's JPEG (4:2:2, quality 95, made from
 * the ISP's YUYV), written to DCIM/Camera as it comes with the way the iPad
 * was held in its EXIF -- never decoded and encoded again.
 */
package os.slate.camera;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.ExifInterface;
import android.media.Image;
import android.media.ImageReader;
import android.media.MediaScannerConnection;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.util.Size;
import android.view.Gravity;
import android.view.OrientationEventListener;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class CameraActivity extends Activity implements SurfaceHolder.Callback {
    private static final String TAG = "SlateCamera";
    private static final int REQUEST_PERMISSIONS = 1;
    private static final byte JPEG_QUALITY = 95;
    // The preview is never larger than this (the sensor's largest mode).
    private static final int MAX_PREVIEW_PIXELS = 1280 * 800;

    private CameraManager manager;
    private String[] cameraIds = new String[0];
    private int cameraIndex;

    private SurfaceView preview;
    private FrameLayout previewFrame;
    private Button shutter;
    private Button switcher;

    private HandlerThread thread;
    private Handler handler;
    private CameraDevice device;
    private CameraCaptureSession session;
    private ImageReader jpegReader;
    private Size previewSize;
    private int sensorOrientation;
    private boolean front;
    private boolean surfaceReady;
    private boolean resumed;

    // How the iPad is held, from the accelerometer, in degrees clockwise.
    private OrientationEventListener orientationListener;
    private volatile int deviceOrientation;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        manager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        previewFrame = new FrameLayout(this);
        preview = new SurfaceView(this);
        preview.getHolder().addCallback(this);
        previewFrame.addView(preview, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.CENTER));
        root.addView(previewFrame, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER);
        bar.setBackgroundColor(0x80000000);
        int pad = dp(12);
        bar.setPadding(pad, pad, pad, pad);
        switcher = new Button(this);
        switcher.setText(R.string.switch_camera);
        switcher.setOnClickListener(v -> switchCamera());
        shutter = new Button(this);
        shutter.setText(R.string.shutter);
        shutter.setOnClickListener(v -> takePicture());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(16), 0, dp(16), 0);
        bar.addView(switcher, lp);
        bar.addView(shutter, lp);
        root.addView(bar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM));
        setContentView(root);

        orientationListener = new OrientationEventListener(this) {
            @Override
            public void onOrientationChanged(int degrees) {
                if (degrees != ORIENTATION_UNKNOWN) {
                    deviceOrientation = ((degrees + 45) / 90 * 90) % 360;
                }
            }
        };

        try {
            cameraIds = sortedCameras();
        } catch (CameraAccessException e) {
            Log.e(TAG, "cameras", e);
        }
        switcher.setEnabled(cameraIds.length > 1);
        shutter.setEnabled(false);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // The back camera first.
    private String[] sortedCameras() throws CameraAccessException {
        List<String> back = new ArrayList<>(), other = new ArrayList<>();
        for (String id : manager.getCameraIdList()) {
            Integer facing = manager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                back.add(id);
            } else {
                other.add(id);
            }
        }
        back.addAll(other);
        return back.toArray(new String[0]);
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        if (orientationListener.canDetectOrientation()) orientationListener.enable();
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED
                || checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                        != PackageManager.PERMISSION_GRANTED
                || checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                        != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.CAMERA,
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQUEST_PERMISSIONS);
            return;
        }
        startThread();
        openCamera();
    }

    @Override
    protected void onPause() {
        resumed = false;
        orientationListener.disable();
        closeCamera();
        stopThread();
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        if (code != REQUEST_PERMISSIONS) return;
        for (int r : results) {
            if (r != PackageManager.PERMISSION_GRANTED) {
                Toast.makeText(this, R.string.need_permission, Toast.LENGTH_LONG).show();
                finish();
                return;
            }
        }
        // onResume runs again after the dialog and opens the camera.
    }

    private void startThread() {
        if (thread != null) return;
        thread = new HandlerThread("camera");
        thread.start();
        handler = new Handler(thread.getLooper());
    }

    private void stopThread() {
        if (thread == null) return;
        thread.quitSafely();
        try {
            thread.join();
        } catch (InterruptedException ignored) {
        }
        thread = null;
        handler = null;
    }

    // ---- opening ----------------------------------------------------------

    private void openCamera() {
        if (cameraIds.length == 0) {
            Toast.makeText(this, R.string.no_camera, Toast.LENGTH_LONG).show();
            return;
        }
        String id = cameraIds[cameraIndex % cameraIds.length];
        try {
            CameraCharacteristics cc = manager.getCameraCharacteristics(id);
            Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
            front = facing != null && facing == CameraCharacteristics.LENS_FACING_FRONT;
            Integer so = cc.get(CameraCharacteristics.SENSOR_ORIENTATION);
            sensorOrientation = so == null ? 0 : so;
            StreamConfigurationMap map =
                    cc.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            Size jpegSize = largest(map.getOutputSizes(ImageFormat.JPEG));
            previewSize = choosePreview(map.getOutputSizes(SurfaceHolder.class), jpegSize);
            Log.i(TAG, "camera " + id + (front ? " (front)" : " (back)") + ": preview "
                    + previewSize + ", photo " + jpegSize + ", sensor at " + sensorOrientation);

            jpegReader = ImageReader.newInstance(jpegSize.getWidth(), jpegSize.getHeight(),
                    ImageFormat.JPEG, 2);
            jpegReader.setOnImageAvailableListener(this::saveJpeg, handler);

            layoutPreview();
            // The session starts once the surface has this size (surfaceChanged).
            android.graphics.Rect frame = preview.getHolder().getSurfaceFrame();
            surfaceReady = preview.getHolder().getSurface().isValid()
                    && frame.width() == previewSize.getWidth()
                    && frame.height() == previewSize.getHeight();
            preview.getHolder().setFixedSize(previewSize.getWidth(), previewSize.getHeight());

            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice d) {
                    device = d;
                    startSession();
                }

                @Override
                public void onDisconnected(CameraDevice d) {
                    d.close();
                    if (device == d) device = null;
                }

                @Override
                public void onError(CameraDevice d, int error) {
                    d.close();
                    if (device == d) device = null;
                    fail("error " + error);
                }
            }, handler);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.e(TAG, "open", e);
            fail(e.getMessage());
        }
    }

    private static Size largest(Size[] sizes) {
        Size best = sizes[0];
        for (Size s : sizes) {
            if ((long) s.getWidth() * s.getHeight() > (long) best.getWidth() * best.getHeight()) {
                best = s;
            }
        }
        return best;
    }

    // The largest preview with the photo's shape, so the preview shows what
    // the photo will (the HAL cuts both from the same frame).
    private static Size choosePreview(Size[] sizes, Size photo) {
        Size best = null;
        for (Size s : sizes) {
            if ((long) s.getWidth() * s.getHeight() > MAX_PREVIEW_PIXELS) continue;
            if ((long) s.getWidth() * photo.getHeight() != (long) photo.getWidth() * s.getHeight()) {
                continue;
            }
            if (best == null || s.getWidth() > best.getWidth()) best = s;
        }
        return best != null ? best : largest(sizes);
    }

    // The preview at its own shape, as large as fits; turned as Camera2
    // turns the buffers (by the sensor's orientation).
    private void layoutPreview() {
        boolean turned = sensorOrientation % 180 != 0;
        final int pw = turned ? previewSize.getHeight() : previewSize.getWidth();
        final int ph = turned ? previewSize.getWidth() : previewSize.getHeight();
        previewFrame.post(() -> {
            int fw = previewFrame.getWidth(), fh = previewFrame.getHeight();
            if (fw == 0 || fh == 0) return;
            int w = fw, h = (int) ((long) fw * ph / pw);
            if (h > fh) {
                h = fh;
                w = (int) ((long) fh * pw / ph);
            }
            preview.setLayoutParams(new FrameLayout.LayoutParams(w, h, Gravity.CENTER));
        });
    }

    private void startSession() {
        if (device == null || !surfaceReady) return;
        try {
            List<android.view.Surface> outputs = Arrays.asList(
                    preview.getHolder().getSurface(), jpegReader.getSurface());
            device.createCaptureSession(outputs, new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession s) {
                    if (device == null) return;
                    session = s;
                    try {
                        CaptureRequest.Builder b =
                                device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                        b.addTarget(preview.getHolder().getSurface());
                        s.setRepeatingRequest(b.build(), null, handler);
                        runOnUiThread(() -> shutter.setEnabled(true));
                    } catch (CameraAccessException | IllegalStateException e) {
                        Log.e(TAG, "preview", e);
                        fail(e.getMessage());
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession s) {
                    fail("configuration");
                }
            }, handler);
        } catch (CameraAccessException | IllegalStateException e) {
            Log.e(TAG, "session", e);
            fail(e.getMessage());
        }
    }

    private void closeCamera() {
        shutter.setEnabled(false);
        if (session != null) {
            session.close();
            session = null;
        }
        if (device != null) {
            device.close();
            device = null;
        }
        if (jpegReader != null) {
            jpegReader.close();
            jpegReader = null;
        }
    }

    private void switchCamera() {
        if (cameraIds.length < 2) return;
        closeCamera();
        cameraIndex = (cameraIndex + 1) % cameraIds.length;
        openCamera();
    }

    private void fail(String why) {
        runOnUiThread(() -> {
            shutter.setEnabled(false);
            Toast.makeText(this, getString(R.string.failed, why), Toast.LENGTH_LONG).show();
        });
    }

    // ---- the photo --------------------------------------------------------

    private void takePicture() {
        if (device == null || session == null) return;
        shutter.setEnabled(false);
        try {
            CaptureRequest.Builder b =
                    device.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
            b.addTarget(jpegReader.getSurface());
            b.addTarget(preview.getHolder().getSurface());
            b.set(CaptureRequest.JPEG_QUALITY, JPEG_QUALITY);
            session.capture(b.build(), null, handler);
        } catch (CameraAccessException | IllegalStateException e) {
            Log.e(TAG, "capture", e);
            fail(e.getMessage());
        }
    }

    // How to turn the photo upright: the sensor's mounting and how the
    // iPad is held (the other way round for the front camera, which faces
    // the holder).
    private int photoRotation() {
        int d = deviceOrientation;
        return front ? (sensorOrientation - d + 360) % 360 : (sensorOrientation + d) % 360;
    }

    private static int exifOrientation(int degrees) {
        switch (degrees) {
            case 90: return ExifInterface.ORIENTATION_ROTATE_90;
            case 180: return ExifInterface.ORIENTATION_ROTATE_180;
            case 270: return ExifInterface.ORIENTATION_ROTATE_270;
            default: return ExifInterface.ORIENTATION_NORMAL;
        }
    }

    private void saveJpeg(ImageReader reader) {
        File file = null;
        try (Image image = reader.acquireNextImage()) {
            if (image == null) return;
            ByteBuffer buf = image.getPlanes()[0].getBuffer();
            byte[] bytes = new byte[buf.remaining()];
            buf.get(bytes);

            File dir = new File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DCIM), "Camera");
            if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("no " + dir);
            String name = "IMG_" + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
                    .format(new Date());
            file = new File(dir, name + ".jpg");
            for (int i = 1; file.exists(); i++) file = new File(dir, name + "_" + i + ".jpg");
            try (FileOutputStream out = new FileOutputStream(file)) {
                out.write(bytes);
            }

            ExifInterface exif = new ExifInterface(file.getPath());
            exif.setAttribute(ExifInterface.TAG_ORIENTATION,
                    Integer.toString(exifOrientation(photoRotation())));
            exif.setAttribute(ExifInterface.TAG_DATETIME,
                    new SimpleDateFormat("yyyy:MM:dd HH:mm:ss", Locale.US).format(new Date()));
            exif.setAttribute(ExifInterface.TAG_MAKE, "Apple");
            exif.setAttribute(ExifInterface.TAG_MODEL, "iPad 2 (Slate OS)");
            exif.saveAttributes();

            MediaScannerConnection.scanFile(this, new String[] {file.getPath()},
                    new String[] {"image/jpeg"}, null);
            final String shown = file.getName();
            runOnUiThread(() -> Toast.makeText(this, getString(R.string.saved, shown),
                    Toast.LENGTH_SHORT).show());
        } catch (IOException | IllegalStateException e) {
            Log.e(TAG, "save " + file, e);
            fail(e.getMessage());
        } finally {
            runOnUiThread(() -> shutter.setEnabled(session != null && resumed));
        }
    }

    // ---- the preview's surface ---------------------------------------------

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int w, int h) {
        if (previewSize == null || w != previewSize.getWidth() || h != previewSize.getHeight()) {
            return;  // setFixedSize has not reached it yet
        }
        if (!surfaceReady) {
            surfaceReady = true;
            if (handler != null) handler.post(this::startSession);
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        surfaceReady = false;
    }
}
