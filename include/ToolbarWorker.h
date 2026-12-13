#ifndef TOOLBARWORKER_H
#define TOOLBARWORKER_H
#include "includes_juce.h"

class ToolbarWorker  : public Component,
		       public ButtonListener
{
public:
	ToolbarWorker(void *ptr);
	~ToolbarWorker();

	void resized();
	void buttonClicked (Button* buttonThatWasClicked);

private:
	Toolbar* toolbar;
	TooltipWindow tooltipWindow;
	void *compObjPtr;
};
#endif
