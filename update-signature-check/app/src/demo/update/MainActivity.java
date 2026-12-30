package demo.update;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    static final String MESSAGE = "@MESSAGE@";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        view.setText(MESSAGE);
        setContentView(view);
        Log.i("UpdateDemo", MESSAGE);
    }
}
