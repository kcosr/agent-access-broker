package dev.agentaccess.broker;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/**
 * Trampoline for the static launcher shortcut. Android launches static shortcuts with
 * FLAG_ACTIVITY_CLEAR_TASK; routing through a separate affinity-less activity keeps a live
 * MainActivity WebView intact so Cancel returns to the current portal page.
 */
public final class EditConnectionShortcutActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent openEditor = new Intent(this, MainActivity.class)
                .setAction(MainActivity.ACTION_EDIT_CONNECTION)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        startActivity(openEditor);
        finish();
    }
}
