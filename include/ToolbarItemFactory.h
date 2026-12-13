#include "includes_juce.h"
#include "ImageData.h"
#include "Toolbar.h"

class ApplicationToolbarItemFactory   : public ToolbarItemFactory
{
        public:
        ApplicationToolbarItemFactory() {}
        ~ApplicationToolbarItemFactory() {}

        enum DemoToolbarItemIds
        {
            infoButton = 1,
        };

        void getAllToolbarItemIds (Array <int>& ids)
        {
            ids.add (infoButton);
            ids.add (separatorBarId);
            ids.add (spacerId);
            ids.add (flexibleSpacerId);
        }

        void getDefaultItemSet (Array <int>& ids)
        {
            ids.add (separatorBarId);
            ids.add (flexibleSpacerId);
            ids.add (flexibleSpacerId);
            ids.add (separatorBarId);
            ids.add (infoButton);
            ids.add (separatorBarId);
        }

        ToolbarItemComponent* createItem (const int itemId)
        {
            switch (itemId)
            {
            case infoButton:
		button1Info = new ToolbarButton (itemId, T("info"), Drawable::createFromImageData (ImageData::letteri3_png, ImageData::letteri3_pngSize), 0);
		return button1Info;

            default:
                break;
            }

            return 0;
        }
    private:

};

ApplicationToolbarItemFactory factory;
