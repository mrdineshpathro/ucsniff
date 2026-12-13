#include "includes_juce.h"
#include "ThemeComponent.h"

class ColorWindow : public DocumentWindow
{

public:
        ColorWindow(void *ptr)
                : DocumentWindow(T("Theme Chooser"),
                        Colours::lightgrey,
                        DocumentWindow::allButtons,
                        true)
        {
                ThemeComponent* themes = new ThemeComponent(ptr);
                setContentComponent(themes, true, true);
                centreWithSize(getWidth(),getHeight());
                setVisible(true);
                setResizable(true,true);
        }

        ~ColorWindow()
        {

        }

        void closeButtonPressed()
        {
                delete this;
        }
};
